"""SIEM connectors: CogniSecure alerts and audit events go to Splunk, Elasticsearch (ELK) and
Microsoft Sentinel, and high-severity alerts to a chat webhook.

Each connector is off unless its settings are present, so the product runs offline by default.
Events wait in a bounded queue and a background thread sends them in batches, so a slow or
unreachable SIEM never slows detection. Every request goes through ``ngfw.outbound.fetch``:
redirects are refused, so a token is never re-sent to another address, and certificates are
always checked. ``SIEM_CA_FILE`` can add a private certificate authority; it cannot turn checks off.

  Splunk HTTP Event Collector     SPLUNK_HEC_URL, SPLUNK_HEC_TOKEN, SPLUNK_HEC_INDEX, SPLUNK_SOURCETYPE
  Elasticsearch bulk API          ELASTIC_URL, ELASTIC_API_KEY, ELASTIC_INDEX
  Microsoft Sentinel (Azure Monitor Logs Ingestion API)
                                  SENTINEL_DCE_URL, SENTINEL_DCR_ID, SENTINEL_STREAM,
                                  AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET, AZURE_AUTHORITY_HOST
  Sentinel, legacy HTTP Data Collector API (retired by Microsoft)
                                  SENTINEL_WORKSPACE_ID, SENTINEL_SHARED_KEY
  Chat webhook                    ALERT_WEBHOOK_URL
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
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from ..outbound import fetch

log = logging.getLogger("ngfw.siem")

BATCH = 500             # events in one request at most
LINGER = 1.0            # seconds to wait for more events before sending a batch
SENTINEL_MAX_BYTES = 900_000    # the Logs Ingestion API accepts up to 1 MB per call


def _context(env) -> ssl.SSLContext | None:
    ca = env.get("SIEM_CA_FILE")
    if not ca:
        return None
    ctx = ssl.create_default_context()      # keeps the system's authorities and all checks
    ctx.load_verify_locations(cafile=ca)
    return ctx


def _post(url: str, body: bytes, headers: dict, *, content_type: str = "application/json",
          context: ssl.SSLContext | None = None, timeout: float = 10) -> bytes:
    req = urllib.request.Request(url, data=body, headers={"Content-Type": content_type, **headers}, method="POST")
    return fetch(req, timeout, limit=1024 * 1024, context=context)


def _iso(ts) -> str:
    try:
        return dt.datetime.fromtimestamp(float(ts), dt.timezone.utc).isoformat().replace("+00:00", "Z")
    except (TypeError, ValueError):
        return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def kind_of(ev: dict) -> str:
    """``alert`` for a detected threat, ``audit`` for an administrative action, otherwise ``event``."""
    if ev.get("type") == "flow" and ev.get("label") not in (None, "BENIGN", "RULE_MATCH"):
        return "alert"
    if ev.get("type") in ("admin", "approval", "soar", "auth"):
        return "audit"
    return "event"


def _json(ev) -> str:
    return json.dumps(ev, default=str, separators=(",", ":"))


class PartialDelivery(Exception):
    """Some events of a batch were accepted. ``retry`` holds those worth sending again (the server was
    busy or failing); the rest were refused for good and must not be sent twice."""

    def __init__(self, message: str, delivered: int, refused: int, retry: list[dict]):
        super().__init__(message)
        self.delivered, self.refused, self.retry = delivered, refused, retry


class Connector:
    name = ""

    def __init__(self, env, context):
        self.env, self.context = env, context
        self.sent = self.errors = 0
        self.last_error: str | None = None
        self.last_success: float | None = None

    def send(self, events: list[dict]) -> None:
        raise NotImplementedError

    def status(self) -> dict:
        return {"sent": self.sent, "errors": self.errors, "last_error": self.last_error,
                "last_success": self.last_success}


class Splunk(Connector):
    """HTTP Event Collector: one POST with the events one after another, as HEC accepts."""
    name = "splunk"

    def __init__(self, env, context):
        super().__init__(env, context)
        u = urllib.parse.urlsplit(env["SPLUNK_HEC_URL"])
        path = u.path if u.path not in ("", "/") else "/services/collector/event"
        self.url = urllib.parse.urlunsplit((u.scheme, u.netloc, path, u.query, ""))
        self.token = env.get("SPLUNK_HEC_TOKEN", "")
        self.index = env.get("SPLUNK_HEC_INDEX")
        self.sourcetype = env.get("SPLUNK_SOURCETYPE") or "cognisecure:ngfw"
        self.host = socket.gethostname()

    def send(self, events):
        lines = []
        for ev in events:
            item = {"time": round(float(ev.get("ts") or time.time()), 3), "host": self.host, "source": "cognisecure",
                    "sourcetype": self.sourcetype, "event": {"cs_kind": kind_of(ev), **ev}}
            if self.index:
                item["index"] = self.index
            lines.append(_json(item))
        reply = _post(self.url, "\n".join(lines).encode(), {"Authorization": f"Splunk {self.token}"},
                      context=self.context)
        r = json.loads(reply or b"{}")
        if r.get("code", 0) != 0:
            raise RuntimeError(f"Splunk refused the events: {r.get('text')} (code {r.get('code')})")


class Elastic(Connector):
    """The ``_bulk`` API, with fields that follow the Elastic Common Schema where one exists."""
    name = "elastic"

    def __init__(self, env, context):
        super().__init__(env, context)
        u = urllib.parse.urlsplit(env["ELASTIC_URL"])
        parts = [p for p in u.path.split("/") if p]
        # Older settings named a document address such as http://elk:9200/cognisecure/_doc
        index = parts[0] if parts and parts[-1] == "_doc" else None
        if index:
            parts = []
        self.url = urllib.parse.urlunsplit((u.scheme, u.netloc, "/".join([""] + parts + ["_bulk"]), "", ""))
        self.index = env.get("ELASTIC_INDEX") or index or "cognisecure-events"
        self.key = env.get("ELASTIC_API_KEY")

    # Event types share field names with different shapes (``playbook`` is a name in one event and an
    # object in another), so copying every field would break Elasticsearch's dynamic mapping. The whole
    # event goes in ECS ``event.original``; these fields are copied with one fixed type each.
    TEXT = ("type", "label", "severity", "action", "rationale", "detector", "enforcement", "rule_id", "flow_id",
            "approval_id", "playbook", "by", "user", "proto", "status", "outcome", "reason", "zone", "category")
    NUMBER = ("threat_score", "confidence", "src_port", "dst_port", "bytes", "packets")

    @classmethod
    def document(cls, ev: dict) -> dict:
        kind = kind_of(ev)
        fields = {"kind": kind}
        for k in cls.TEXT:
            v = ev.get(k)
            if isinstance(v, (str, int, float)) and not isinstance(v, bool):
                fields[k] = str(v)
        for k in cls.NUMBER:
            v = ev.get(k)
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                fields[k] = float(v)
        doc = {"@timestamp": _iso(ev.get("ts")), "message": ev.get("rationale") or ev.get("action") or ev.get("label"),
               "event": {"kind": "alert" if kind == "alert" else "event", "module": "cognisecure",
                         "dataset": f"cognisecure.{kind}", "action": ev.get("action"), "severity_label": ev.get("severity"),
                         "original": _json(ev)},
               "observer": {"vendor": "CogniSecure", "product": "NGFW", "type": "firewall"},
               "cognisecure": fields}
        if ev.get("src_ip"):
            doc["source"] = {"ip": ev["src_ip"]}
        if ev.get("dst_ip"):
            doc["destination"] = {"ip": ev["dst_ip"], **({"port": ev["dst_port"]} if ev.get("dst_port") is not None else {})}
        if ev.get("label"):
            doc["threat"] = {"indicator": {"type": ev["label"]}}
        if ev.get("by") or (ev.get("user") not in (None, "-")):
            doc["user"] = {"name": ev.get("by") or ev.get("user")}
        return doc

    def send(self, events):
        lines = []
        for ev in events:
            lines.append(_json({"create": {"_index": self.index}}))
            lines.append(_json(self.document(ev)))
        h = {"Authorization": f"ApiKey {self.key}"} if self.key else {}
        reply = json.loads(_post(self.url, ("\n".join(lines) + "\n").encode(), h,
                                 content_type="application/x-ndjson", context=self.context) or b"{}")
        if reply.get("errors"):
            results = [next(iter(i.values()), {}) for i in reply.get("items", [])]
            if len(results) != len(events):
                raise RuntimeError(f"Elasticsearch reported errors for a batch of {len(events)} events")
            bad = [(ev, r) for ev, r in zip(events, results) if r.get("error")]
            retry = [ev for ev, r in bad if int(r.get("status") or 0) == 429 or int(r.get("status") or 0) >= 500]
            first = bad[0][1]["error"] if bad else {}
            raise PartialDelivery(f"Elasticsearch refused {len(bad)} of {len(events)} events: "
                                  f"{first.get('type')}: {first.get('reason')}",
                                  len(events) - len(bad), len(bad) - len(retry), retry)


class Sentinel(Connector):
    """Azure Monitor Logs Ingestion API, the supported way to send custom logs to Sentinel.

    Signs in with a Microsoft Entra application (client credentials), then posts to a data
    collection rule's stream. The rule maps these columns to a custom table, for example
    ``CogniSecure_CL``; deploy/sentinel/ has the table and rule definitions.
    NOT TESTED AGAINST AZURE: built from Microsoft's documentation and tested against a local mock.
    """
    name = "sentinel"
    SCOPE = "https://monitor.azure.com//.default"
    API_VERSION = "2023-01-01"

    def __init__(self, env, context):
        super().__init__(env, context)
        self.dce = env["SENTINEL_DCE_URL"].rstrip("/")
        self.dcr = env["SENTINEL_DCR_ID"]
        self.stream = env.get("SENTINEL_STREAM") or "Custom-CogniSecure_CL"
        self.authority = (env.get("AZURE_AUTHORITY_HOST") or "https://login.microsoftonline.com").rstrip("/")
        self.tenant, self.client = env.get("AZURE_TENANT_ID", ""), env.get("AZURE_CLIENT_ID", "")
        self.secret = env.get("AZURE_CLIENT_SECRET", "")
        self._token: tuple[str, float] | None = None
        self.url = (f"{self.dce}/dataCollectionRules/{urllib.parse.quote(self.dcr)}/streams/"
                    f"{urllib.parse.quote(self.stream)}?api-version={self.API_VERSION}")

    def token(self) -> str:
        if self._token and self._token[1] > time.time():
            return self._token[0]
        form = urllib.parse.urlencode({"client_id": self.client, "client_secret": self.secret,
                                       "grant_type": "client_credentials", "scope": self.SCOPE}).encode()
        r = json.loads(_post(f"{self.authority}/{urllib.parse.quote(self.tenant)}/oauth2/v2.0/token", form, {},
                             content_type="application/x-www-form-urlencoded", context=self.context))
        self._token = (r["access_token"], time.time() + max(60, int(r.get("expires_in", 3600))) - 300)
        return self._token[0]

    @staticmethod
    def row(ev: dict) -> dict:
        return {"TimeGenerated": _iso(ev.get("ts")), "Kind": kind_of(ev), "EventType": ev.get("type"),
                "Severity": ev.get("severity"), "Label": ev.get("label"), "Action": ev.get("action"),
                "SrcIp": ev.get("src_ip"), "DstIp": ev.get("dst_ip"), "DstPort": ev.get("dst_port"),
                "UserName": ev.get("by") or ev.get("user"), "Rationale": ev.get("rationale"),
                "Enforcement": ev.get("enforcement"), "Confidence": ev.get("confidence"),
                "FlowId": ev.get("flow_id"), "Detail": json.loads(_json(ev))}

    def send(self, events):
        rows, size = [], 2
        for ev in events:
            r = _json(self.row(ev))
            if rows and size + len(r) + 1 > SENTINEL_MAX_BYTES:
                self._post(rows)
                rows, size = [], 2
            rows.append(r)
            size += len(r) + 1
        if rows:
            self._post(rows)

    def _post(self, rows: list[str]) -> None:
        body = ("[" + ",".join(rows) + "]").encode()
        try:
            _post(self.url, body, {"Authorization": f"Bearer {self.token()}"}, context=self.context)
        except urllib.error.HTTPError as e:
            if e.code == 401:
                self._token = None
            raise


class SentinelLegacy(Connector):
    """Log Analytics HTTP Data Collector API. Microsoft retired it; use the Logs Ingestion API."""
    name = "sentinel_legacy"

    def send(self, events):
        ws, key = self.env["SENTINEL_WORKSPACE_ID"], self.env.get("SENTINEL_SHARED_KEY", "")
        body = ("[" + ",".join(_json(ev) for ev in events) + "]").encode()
        date = dt.datetime.now(dt.timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")
        sig = f"POST\n{len(body)}\napplication/json\nx-ms-date:{date}\n/api/logs"
        mac = base64.b64encode(hmac.new(base64.b64decode(key), sig.encode(), hashlib.sha256).digest()).decode()
        _post(f"https://{ws}.ods.opinsights.azure.com/api/logs?api-version=2016-04-01", body,
              {"Authorization": f"SharedKey {ws}:{mac}", "Log-Type": "CogniSecure", "x-ms-date": date},
              context=self.context)


class Webhook(Connector):
    """Slack, Teams or a SOAR tool. Only high and critical alerts."""
    name = "webhook"

    def send(self, events):
        for ev in events:
            if ev.get("severity") not in ("high", "critical"):
                continue
            text = (f"[CogniSecure] {ev.get('severity', '').upper()} {ev.get('label')} {ev.get('src_ip')} -> "
                    f"{ev.get('dst_ip')}: {ev.get('rationale', '')}")
            _post(self.env["ALERT_WEBHOOK_URL"], json.dumps({"text": text}).encode(), {}, context=self.context)


def configured(env) -> list[Connector]:
    ctx = _context(env)
    out: list[Connector] = []
    if env.get("SPLUNK_HEC_URL"):
        out.append(Splunk(env, ctx))
    if env.get("ELASTIC_URL"):
        out.append(Elastic(env, ctx))
    if env.get("SENTINEL_DCE_URL") and env.get("SENTINEL_DCR_ID"):
        out.append(Sentinel(env, ctx))
    elif env.get("SENTINEL_WORKSPACE_ID"):
        out.append(SentinelLegacy(env, ctx))
    if env.get("ALERT_WEBHOOK_URL"):
        out.append(Webhook(env, ctx))
    return out


class SiemForwarder:
    """Non-blocking: events are queued and shipped in batches by a background thread."""

    def __init__(self, env=None):
        env = dict(os.environ if env is None else env)
        self.q: queue.Queue = queue.Queue(maxsize=10000)
        self.dropped = 0
        self.connectors = configured(env)
        self.enabled = [c.name for c in self.connectors]
        if self.connectors:
            threading.Thread(target=self._loop, daemon=True, name="siem").start()

    # totals across connectors, as the health page has always shown them
    @property
    def sent(self) -> int:
        return sum(c.sent for c in self.connectors)

    @property
    def errors(self) -> int:
        return self.dropped + sum(c.errors for c in self.connectors)

    def status(self) -> dict:
        # "queued" counts every event not yet tried, including a batch being sent right now
        return {"enabled": self.enabled, "sent": self.sent, "errors": self.errors, "queued": self.q.unfinished_tasks,
                "dropped": self.dropped, "connectors": {c.name: c.status() for c in self.connectors}}

    def send(self, event: dict) -> None:
        if self.connectors:
            try:
                self.q.put_nowait(event)
            except queue.Full:
                self.dropped += 1

    def flush(self, timeout: float = 30) -> bool:
        """Wait until everything queued has been tried. For tests and shutdown."""
        end = time.monotonic() + timeout
        while self.q.unfinished_tasks and time.monotonic() < end:
            time.sleep(0.05)
        return not self.q.unfinished_tasks

    def _loop(self) -> None:
        while True:
            batch = [self.q.get()]
            until = time.monotonic() + LINGER
            while len(batch) < BATCH:
                try:
                    batch.append(self.q.get(timeout=max(0.0, until - time.monotonic())))
                except queue.Empty:
                    break
            try:
                for c in self.connectors:
                    self._deliver(c, batch)
            finally:
                for _ in batch:
                    self.q.task_done()

    @staticmethod
    def _deliver(c: Connector, batch: list[dict]) -> None:
        for attempt in (1, 2):
            try:
                c.send(batch)
                c.sent += len(batch)
                c.last_success, c.last_error = time.time(), None
                return
            except PartialDelivery as e:    # never resend what was accepted or refused for good
                c.sent += e.delivered
                c.errors += e.refused
                if e.delivered:
                    c.last_success = time.time()
                c.last_error = f"PartialDelivery: {str(e)[:300]}"
                log.warning("%s: %s", c.name, c.last_error)
                batch = e.retry
                if not batch:
                    return
                if attempt == 2:
                    c.errors += len(batch)
                else:
                    time.sleep(2)
            except Exception as e:      # one retry, then count the batch as lost; detection carries on
                msg = getattr(e, "reason", None) or str(e)
                c.last_error = f"{type(e).__name__}: {str(msg)[:300]}"
                if attempt == 2:
                    c.errors += len(batch)
                    log.warning("%s: %d events not delivered: %s", c.name, len(batch), c.last_error)
                else:
                    time.sleep(2)
