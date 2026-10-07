"""Outbound connectors: Splunk HEC, Elasticsearch (ELK), Microsoft Sentinel (Log Analytics
data collector), generic webhook (Slack / Teams / SOAR tools). All are no-ops unless
configured through environment variables, so the system runs fully offline by default.

  SPLUNK_HEC_URL, SPLUNK_HEC_TOKEN
  ELASTIC_URL (e.g. http://elk:9200/cognisecure/_doc), ELASTIC_API_KEY
  SENTINEL_WORKSPACE_ID, SENTINEL_SHARED_KEY
  ALERT_WEBHOOK_URL
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import logging
import os
import queue
import threading
import urllib.request

log = logging.getLogger("ngfw.siem")


def _post(url: str, body: bytes, headers: dict) -> None:
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", **headers}, method="POST")
    urllib.request.urlopen(req, timeout=5).read()


class SiemForwarder:
    """Non-blocking: events are queued and shipped by a background thread."""

    def __init__(self):
        self.q: queue.Queue = queue.Queue(maxsize=10000)
        self.sent = 0
        self.errors = 0
        self.enabled = [n for n, v in {
            "splunk": os.getenv("SPLUNK_HEC_URL"), "elastic": os.getenv("ELASTIC_URL"),
            "sentinel": os.getenv("SENTINEL_WORKSPACE_ID"), "webhook": os.getenv("ALERT_WEBHOOK_URL")}.items() if v]
        if self.enabled:
            threading.Thread(target=self._loop, daemon=True).start()

    def send(self, event: dict) -> None:
        if self.enabled:
            try:
                self.q.put_nowait(event)
            except queue.Full:
                self.errors += 1

    def _loop(self) -> None:
        while True:
            ev = self.q.get()
            for name in self.enabled:
                try:
                    getattr(self, f"_{name}")(ev)
                    self.sent += 1
                except Exception as e:
                    self.errors += 1
                    log.warning("%s forward failed: %s", name, e)

    def _splunk(self, ev: dict) -> None:
        _post(os.environ["SPLUNK_HEC_URL"], json.dumps({"event": ev, "sourcetype": "cognisecure:ngfw"}).encode(),
              {"Authorization": f"Splunk {os.environ.get('SPLUNK_HEC_TOKEN', '')}"})

    def _elastic(self, ev: dict) -> None:
        h = {"Authorization": f"ApiKey {os.environ['ELASTIC_API_KEY']}"} if os.getenv("ELASTIC_API_KEY") else {}
        _post(os.environ["ELASTIC_URL"], json.dumps({"@timestamp": dt.datetime.utcnow().isoformat(), **ev}).encode(), h)

    def _sentinel(self, ev: dict) -> None:
        ws, key = os.environ["SENTINEL_WORKSPACE_ID"], os.environ.get("SENTINEL_SHARED_KEY", "")
        body = json.dumps([ev]).encode()
        date = dt.datetime.utcnow().strftime("%a, %d %b %Y %H:%M:%S GMT")
        sig = f"POST\n{len(body)}\napplication/json\nx-ms-date:{date}\n/api/logs"
        mac = base64.b64encode(hmac.new(base64.b64decode(key), sig.encode(), hashlib.sha256).digest()).decode()
        _post(f"https://{ws}.ods.opinsights.azure.com/api/logs?api-version=2016-04-01", body,
              {"Authorization": f"SharedKey {ws}:{mac}", "Log-Type": "CogniSecure", "x-ms-date": date})

    def _webhook(self, ev: dict) -> None:
        if ev.get("severity") not in ("high", "critical"):
            return
        text = f"[CogniSecure] {ev.get('severity', '').upper()} {ev.get('label')} {ev.get('src_ip')} -> {ev.get('dst_ip')}: {ev.get('rationale', '')}"
        _post(os.environ["ALERT_WEBHOOK_URL"], json.dumps({"text": text}).encode(), {})
