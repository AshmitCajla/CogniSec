"""End to end: the real product sends alerts and audit events to real Splunk and Elasticsearch.

Run through scripts/siem_lab.sh, which starts the containers and sets the settings below. Each
test starts CogniSecure with only that SIEM configured, causes a port scan (alerts) and a rule
change (an audit event), then searches the SIEM for exactly those events.

Microsoft Sentinel has no local equivalent; see test_siem_connectors.py (mock, NOT TESTED AGAINST AZURE).
"""
import base64
import json
import os
import random
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import uuid

import pytest

pytestmark = pytest.mark.skipif(os.getenv("SIEM_LIVE") != "1", reason="BLOCKED BY ENVIRONMENT: run scripts/siem_lab.sh")

PORT = 8079
BASE = f"http://127.0.0.1:{PORT}"
PW = "Siem-Live-Test-Phrase-42"


def _call(path, body=None, key=None, token=None, method=None):
    h = {"Content-Type": "application/json", **({"X-API-Key": key} if key else {}),
         **({"Authorization": f"Bearer {token}"} if token else {})}
    req = urllib.request.Request(f"{BASE}/api/v1{path}", json.dumps(body).encode() if body is not None else None, h,
                                 method=method or ("POST" if body is not None else "GET"))
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def run_product(tmp, siem_env):
    """Start CogniSecure with one SIEM configured, send a scan and a rule change. Returns the markers."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SPLUNK_", "ELASTIC_", "SENTINEL_", "AZURE_"))}
    env.update({"NGFW_STATE": "sqlite", "NGFW_STATE_PATH": str(tmp / "s.db"), "NGFW_AUDIT": str(tmp / "a.jsonl"),
                "NGFW_AUDIT_KEY": "k" * 48, "NGFW_MFA_KEY": "m" * 48, "JWT_SECRET": "j" * 48,
                "NGFW_BACKUP_DIR": str(tmp / "b"), "NGFW_MIN_FREE_MB": "0", "NGFW_DETECTOR": "flow",
                "NGFW_MODE": "assisted", **siem_env})
    env.pop("AUTH_DISABLED", None)
    seed = f"""
from ngfw.security.auth import Identity
from ngfw.state.store import SQLiteStore
i = Identity(SQLiteStore({str(tmp / 's.db')!r})); i.create_user('boss', {PW!r}, 'admin')
print(i.issue_api_key('sensor', 'collector'))"""
    key = subprocess.run([sys.executable, "-c", seed], env=env, capture_output=True, text=True, check=True).stdout.split()[-1]
    log = open(tmp / "server.log", "w+")
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "ngfw.api.server:app", "--port", str(PORT),
                             "--log-level", "warning"], env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(240):
            try:
                with urllib.request.urlopen(BASE + "/readyz", timeout=2) as r:
                    if r.status == 200:
                        break
            except OSError:
                assert proc.poll() is None, open(tmp / "server.log").read()[-3000:]
            time.sleep(0.5)
        scanner = f"203.0.113.{random.randint(2, 250)}"
        run = uuid.uuid4().hex[:12]
        _call("/flows", [{"src_ip": scanner, "dst_ip": "10.20.0.1", "dst_port": 2000 + i, "outcome": "refused",
                          "features": {"proto_tcp": 1, "fwd_pkts": 1, "bwd_pkts": 1, "syn_cnt": 1, "rst_cnt": 1}}
                         for i in range(25)], key=key)
        token = _call("/auth/token", {"username": "boss", "password": PW})["access_token"]
        rule = _call("/rules", {"action": "BLOCK", "src_ip": "192.0.2.77", "reason": f"siem live test {run}"}, token=token)
        status = None
        for _ in range(60):              # wait until the forwarder has tried everything
            status = _call("/system/status", token=token)["siem"]
            if status["sent"] >= 2 and status["queued"] == 0:
                break
            time.sleep(1)
        return {"scanner": scanner, "run": run, "rule": rule.get("rule_id") or rule.get("rule", {}).get("rule_id"),
                "status": status}
    finally:
        proc.terminate()
        proc.wait(45)
        log.close()


def poll(fn, seconds=120):
    end, last = time.time() + seconds, None
    while time.time() < end:
        last = fn()
        if last:
            return last
        time.sleep(3)
    return last


@pytest.mark.skipif(not os.getenv("SPLUNK_HEC_URL"), reason="Splunk is not configured")
def test_splunk_receives_alerts_and_audit_events(tmp_path):
    env = {k: os.environ[k] for k in ("SPLUNK_HEC_URL", "SPLUNK_HEC_TOKEN", "SPLUNK_HEC_INDEX") if os.getenv(k)}
    m = run_product(tmp_path, env)
    st = m["status"]["connectors"]["splunk"]
    assert st["errors"] == 0 and st["sent"] >= 2, st
    auth = base64.b64encode(f"admin:{os.environ['SPLUNK_PASSWORD']}".encode()).decode()
    ctx = ssl.create_default_context(cafile=os.environ["SPLUNK_API_CA"]) if os.getenv("SPLUNK_API_CA") else None
    if ctx:
        ctx.check_hostname = False      # Splunk's default management certificate names no host

    def search(q):
        body = urllib.parse.urlencode({"search": f"search {q} | table cs_kind type label src_ip action rationale",
                                       "output_mode": "json", "earliest_time": "-1h"}).encode()
        req = urllib.request.Request(os.environ["SPLUNK_API_URL"] + "/services/search/jobs/export", body,
                                     {"Authorization": f"Basic {auth}"})
        with urllib.request.urlopen(req, timeout=60, context=ctx) as r:
            rows = [json.loads(x).get("result") for x in r.read().decode().splitlines() if x.strip()]
        return [x for x in rows if x]
    idx = f"index={os.getenv('SPLUNK_HEC_INDEX', 'main')} sourcetype=cognisecure:ngfw"
    alerts = poll(lambda: search(f'{idx} cs_kind=alert src_ip="{m["scanner"]}"'))
    assert alerts and alerts[0]["label"] == "PORTSCAN", alerts
    audit = poll(lambda: search(f'{idx} cs_kind=audit "{m["run"]}"'))
    assert audit and audit[0]["type"] == "admin", audit
    print(f"SPLUNK: {len(alerts)} alerts from {m['scanner']} and {len(audit)} audit events for run {m['run']} found")


@pytest.mark.skipif(not os.getenv("ELASTIC_URL"), reason="Elasticsearch is not configured")
def test_elasticsearch_receives_alerts_and_audit_events(tmp_path):
    env = {k: os.environ[k] for k in ("ELASTIC_URL", "ELASTIC_API_KEY", "ELASTIC_INDEX", "SIEM_CA_FILE") if os.getenv(k)}
    assert env["ELASTIC_URL"].startswith("https://") and env.get("SIEM_CA_FILE"), "test with TLS and certificate checks on"
    m = run_product(tmp_path, env)
    st = m["status"]["connectors"]["elastic"]
    assert st["errors"] == 0 and st["sent"] >= 2, st
    ctx = ssl.create_default_context(cafile=env["SIEM_CA_FILE"])       # strict checks, as the product uses
    index = env.get("ELASTIC_INDEX", "cognisecure-events")

    def search(query):
        req = urllib.request.Request(f"{env['ELASTIC_URL']}/{index}/_search?size=100",
                                     json.dumps({"query": query}).encode(),
                                     {"Authorization": f"ApiKey {env['ELASTIC_API_KEY']}", "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
            return [h["_source"] for h in json.load(r)["hits"]["hits"]]
    alerts = poll(lambda: search({"bool": {"filter": [{"term": {"source.ip": m["scanner"]}},
                                                       {"term": {"event.kind": "alert"}}]}}), 60)
    assert alerts and alerts[0]["threat"]["indicator"]["type"] == "PORTSCAN", alerts
    assert alerts[0]["destination"]["ip"] == "10.20.0.1" and alerts[0]["@timestamp"].endswith("Z")
    audit = poll(lambda: search({"bool": {"filter": [{"term": {"event.dataset": "cognisecure.audit"}},
                                                      {"match_phrase": {"event.original": f"siem live test {m['run']}"}}]}}), 60)
    assert audit and audit[0]["user"]["name"] == "boss", audit
    print(f"ELASTICSEARCH: {len(alerts)} alerts from {m['scanner']} and {len(audit)} audit events for run {m['run']} found")
