"""SIEM connectors against local servers that answer like Splunk HEC, Elasticsearch's _bulk API
and the Azure Monitor Logs Ingestion API. tests/integration/test_siem_live.py runs the same
connectors against real Splunk and Elasticsearch containers (scripts/siem_lab.sh)."""
import http.server
import json
import threading
import urllib.parse

import pytest

from ngfw.integrations import siem

ALERT = {"type": "flow", "ts": 1764763200.5, "label": "PORTSCAN", "severity": "high", "action": "BLOCK",
         "src_ip": "198.51.100.66", "dst_ip": "10.20.0.1", "dst_port": 22, "rationale": "scan", "flow_id": "f1",
         "enforcement": "simulated", "confidence": 1.0}
AUDIT = {"type": "admin", "ts": 1764763201.0, "action": "RULE_ADD", "by": "boss", "severity": "info",
         "rationale": "boss add rule r-1 (BLOCK)"}


class Recorder(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.got.append({"path": self.path, "headers": dict(self.headers), "body": body})
        code, reply = self.server.answer(self.path, body)
        self.send_response(code)
        if code in (301, 302, 307):
            self.send_header("Location", "http://127.0.0.1:1/stolen")
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        if reply is not None:
            self.wfile.write(json.dumps(reply).encode())

    def log_message(self, *a):
        pass


@pytest.fixture
def server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Recorder)
    srv.got = []
    srv.answer = lambda path, body: (200, {})
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv, f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def test_nothing_is_sent_unless_configured():
    f = siem.SiemForwarder({})
    f.send(ALERT)
    assert f.enabled == [] and f.q.qsize() == 0


def test_splunk_hec_batches_alerts_and_audit_events(server):
    srv, url = server
    srv.answer = lambda p, b: (200, {"text": "Success", "code": 0})
    f = siem.SiemForwarder({"SPLUNK_HEC_URL": url, "SPLUNK_HEC_TOKEN": "hec-token", "SPLUNK_HEC_INDEX": "cognisecure"})
    f.send(ALERT)
    f.send(AUDIT)
    assert f.flush(10)
    assert len(srv.got) == 1, "two events, one request"
    req = srv.got[0]
    assert req["path"] == "/services/collector/event"
    assert req["headers"]["Authorization"] == "Splunk hec-token"
    events = [json.loads(line) for line in req["body"].decode().splitlines()]
    assert [e["event"]["cs_kind"] for e in events] == ["alert", "audit"]
    assert events[0]["time"] == 1764763200.5 and events[0]["index"] == "cognisecure"
    assert events[0]["sourcetype"] == "cognisecure:ngfw" and events[1]["event"]["by"] == "boss"
    assert f.status()["connectors"]["splunk"]["sent"] == 2


def test_splunk_error_reply_counts_as_failure(server, monkeypatch):
    srv, url = server
    monkeypatch.setattr(siem.time, "sleep", lambda s: None)
    srv.answer = lambda p, b: (200, {"text": "Invalid token", "code": 4})
    f = siem.SiemForwarder({"SPLUNK_HEC_URL": url + "/services/collector/event"})
    f.send(ALERT)
    assert f.flush(10)
    st = f.status()["connectors"]["splunk"]
    assert st["errors"] == 1 and "Invalid token" in st["last_error"] and len(srv.got) == 2   # one retry


def test_elastic_bulk_uses_ndjson_and_ecs_fields(server):
    srv, url = server
    srv.answer = lambda p, b: (200, {"errors": False, "items": []})
    f = siem.SiemForwarder({"ELASTIC_URL": url, "ELASTIC_API_KEY": "es-key"})
    f.send(ALERT)
    f.send(AUDIT)
    assert f.flush(10)
    req = srv.got[0]
    assert req["path"] == "/_bulk" and req["headers"]["Content-Type"] == "application/x-ndjson"
    assert req["headers"]["Authorization"] == "ApiKey es-key"
    lines = [json.loads(x) for x in req["body"].decode().splitlines()]
    assert lines[0] == {"create": {"_index": "cognisecure-events"}}
    alert, audit = lines[1], lines[3]
    assert alert["@timestamp"].startswith("2025-12-03T12:00:00") and alert["event"]["kind"] == "alert"
    assert alert["source"]["ip"] == "198.51.100.66" and alert["destination"]["port"] == 22
    assert alert["threat"]["indicator"]["type"] == "PORTSCAN"
    assert audit["event"]["dataset"] == "cognisecure.audit" and audit["user"]["name"] == "boss"


def test_elastic_old_document_address_still_works(server):
    srv, url = server
    srv.answer = lambda p, b: (200, {"errors": False})
    c = siem.Elastic({"ELASTIC_URL": f"{url}/old-index/_doc"}, None)
    assert c.url == f"{url}/_bulk" and c.index == "old-index"


def test_elastic_partial_failure_is_reported(server, monkeypatch):
    srv, url = server
    monkeypatch.setattr(siem.time, "sleep", lambda s: None)
    srv.answer = lambda p, b: (200, {"errors": True, "items": [
        {"create": {"status": 201}}, {"create": {"status": 400, "error": {"type": "mapper_parsing_exception",
                                                                        "reason": "bad field"}}}]})
    f = siem.SiemForwarder({"ELASTIC_URL": url})
    f.send(ALERT)
    f.send(AUDIT)
    assert f.flush(10)
    st = f.status()["connectors"]["elastic"]
    assert "mapper_parsing_exception" in st["last_error"]
    assert st["sent"] == 1 and st["errors"] == 1 and len(srv.got) == 1      # nothing is sent twice


def test_elastic_retries_only_the_events_the_server_was_too_busy_for(server, monkeypatch):
    srv, url = server
    monkeypatch.setattr(siem.time, "sleep", lambda s: None)
    answers = iter([(200, {"errors": True, "items": [{"create": {"status": 201}}, {"create": {
                        "status": 429, "error": {"type": "es_rejected_execution_exception", "reason": "busy"}}}]}),
                    (200, {"errors": False, "items": [{"create": {"status": 201}}]})])
    srv.answer = lambda p, b: next(answers)
    f = siem.SiemForwarder({"ELASTIC_URL": url})
    f.send(ALERT)
    f.send(AUDIT)
    assert f.flush(10)
    st = f.status()["connectors"]["elastic"]
    assert st["sent"] == 2 and st["errors"] == 0 and len(srv.got) == 2
    assert len(srv.got[1]["body"].decode().splitlines()) == 2       # only the refused event went again


def test_elastic_documents_keep_one_type_per_field():
    """A real Elasticsearch refused events whose fields changed shape (playbook as a name, then an object)."""
    a = siem.Elastic.document({**ALERT, "playbook": "PB-02"})
    b = siem.Elastic.document({**AUDIT, "playbook": {"id": "PB-02", "steps": [{"ms": 3}]}, "threat_score": 0.9})
    assert a["cognisecure"]["playbook"] == "PB-02" and "playbook" not in b["cognisecure"]
    assert b["cognisecure"]["threat_score"] == 0.9 and '"steps"' in b["event"]["original"]
    assert all(not isinstance(v, (dict, list)) for d in (a, b) for v in d["cognisecure"].values())


def test_sentinel_logs_ingestion_api(server):
    """NOT TESTED AGAINST AZURE: this local server follows Microsoft's documented requests."""
    srv, url = server

    def answer(path, body):
        if path.endswith("/oauth2/v2.0/token"):
            return 200, {"token_type": "Bearer", "expires_in": 3599, "access_token": "aad-token"}
        return 204, None
    srv.answer = answer
    f = siem.SiemForwarder({"SENTINEL_DCE_URL": url + "/", "SENTINEL_DCR_ID": "dcr-0123456789abcdef",
                            "AZURE_TENANT_ID": "tenant-1", "AZURE_CLIENT_ID": "app-1", "AZURE_CLIENT_SECRET": "s3cret",
                            "AZURE_AUTHORITY_HOST": url})
    f.send(ALERT)
    f.send(AUDIT)
    assert f.flush(10)
    f.send(ALERT)
    assert f.flush(10)
    token, ingest, again = srv.got
    assert token["path"] == "/tenant-1/oauth2/v2.0/token"
    form = urllib.parse.parse_qs(token["body"].decode())
    assert form == {"client_id": ["app-1"], "client_secret": ["s3cret"], "grant_type": ["client_credentials"],
                    "scope": ["https://monitor.azure.com//.default"]}
    assert ingest["path"] == ("/dataCollectionRules/dcr-0123456789abcdef/streams/Custom-CogniSecure_CL"
                              "?api-version=2023-01-01")
    assert ingest["headers"]["Authorization"] == "Bearer aad-token"
    rows = json.loads(ingest["body"])
    assert [r["Kind"] for r in rows] == ["alert", "audit"]
    assert rows[0]["TimeGenerated"].startswith("2025-12-03T12:00:00") and rows[0]["SrcIp"] == "198.51.100.66"
    assert rows[1]["UserName"] == "boss" and rows[1]["Detail"]["action"] == "RULE_ADD"
    assert again["headers"]["Authorization"] == "Bearer aad-token", "the token is reused, not fetched again"


def test_sentinel_splits_large_batches(monkeypatch):
    sent = []
    c = siem.Sentinel({"SENTINEL_DCE_URL": "http://x", "SENTINEL_DCR_ID": "d"}, None)
    monkeypatch.setattr(c, "_post", lambda rows: sent.append(rows))
    big = [{**ALERT, "rationale": "x" * 5000} for _ in range(400)]
    c.send(big)
    assert len(sent) > 1 and sum(map(len, sent)) == 400
    assert all(sum(len(r) + 1 for r in rows) < 1_000_000 for rows in sent)


@pytest.mark.parametrize("env", [
    {"SPLUNK_HEC_URL": "{url}", "SPLUNK_HEC_TOKEN": "secret-token"},
    {"ELASTIC_URL": "{url}", "ELASTIC_API_KEY": "secret-token"},
    {"SENTINEL_DCE_URL": "{url}", "SENTINEL_DCR_ID": "d", "AZURE_TENANT_ID": "t", "AZURE_CLIENT_SECRET": "secret-token",
     "AZURE_AUTHORITY_HOST": "{url}"},
], ids=["splunk", "elastic", "sentinel"])
def test_connectors_refuse_redirects(server, monkeypatch, env):
    srv, url = server
    monkeypatch.setattr(siem.time, "sleep", lambda s: None)
    srv.answer = lambda p, b: (302, None)
    f = siem.SiemForwarder({k: v.format(url=url) for k, v in env.items()})
    f.send(ALERT)
    assert f.flush(10)
    st = next(iter(f.status()["connectors"].values()))
    assert st["errors"] == 1 and st["sent"] == 0 and "redirect refused" in st["last_error"]
    assert all(r["path"] != "/stolen" for r in srv.got)
    assert "secret-token" not in json.dumps(f.status())


def test_a_private_authority_cannot_turn_off_checks(tmp_path):
    import ssl
    import urllib.request

    from ngfw.outbound import fetch
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with pytest.raises(ValueError, match="cannot be turned off"):
        fetch(urllib.request.Request("https://127.0.0.1:1/"), 1, context=ctx)


def test_queue_full_drops_and_counts(monkeypatch):
    f = siem.SiemForwarder({})
    f.connectors = [siem.Webhook({"ALERT_WEBHOOK_URL": "http://x"}, None)]
    f.q.maxsize = 1
    f.send(ALERT)
    f.send(ALERT)
    assert f.dropped == 1 and f.errors == 1


def test_sentinel_rows_match_the_data_collection_rule():
    import os
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    with open(os.path.join(root, "deploy", "sentinel", "dcr.json")) as f:
        dcr = json.load(f)["resources"][0]["properties"]
    with open(os.path.join(root, "deploy", "sentinel", "table.json")) as f:
        table = json.load(f)["properties"]["schema"]["columns"]
    declared = dcr["streamDeclarations"]["Custom-CogniSecure_CL"]["columns"]
    assert declared == table
    assert [c["name"] for c in declared] == list(siem.Sentinel.row(ALERT))
