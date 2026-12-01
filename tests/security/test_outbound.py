"""Outgoing requests must never send a token somewhere else, and credentials must stop working when they expire."""
import http.server
import threading
import time
import urllib.error
import urllib.request

import pytest

from ngfw.outbound import fetch
from ngfw.security.auth import Identity
from ngfw.state.store import MemoryStore


@pytest.fixture
def servers():
    """A server that redirects to a second one, which records every request that it receives."""
    seen, started = [], []

    class Thief(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(dict(self.headers))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"x" * 5000)

        do_POST = do_GET

        def log_message(self, *a):
            pass

    class Redirector(Thief):
        def do_GET(self):
            self.send_response(int(self.path[1:4]))
            self.send_header("Location", f"http://127.0.0.1:{started[0].server_port}/stolen")
            self.end_headers()

        do_POST = do_GET

    for h in (Thief, Redirector):
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), h)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        started.append(s)
    yield [f"http://127.0.0.1:{s.server_port}" for s in started], seen
    for s in started:
        s.shutdown()
        s.server_close()


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
@pytest.mark.parametrize("body", [None, b"{}"])
def test_a_redirect_never_receives_the_token(servers, code, body):
    (thief, redirector), seen = servers
    req = urllib.request.Request(f"{redirector}/{code}", body, {"Authorization": "Splunk secret", "X-API-Key": "secret"})
    with pytest.raises(urllib.error.HTTPError):
        fetch(req, 5)
    assert seen == []
    if body and code in (301, 302, 303):        # Python's default would have followed it, with the token
        urllib.request.urlopen(req, timeout=5).read()
        assert seen[0]["Authorization"] == "Splunk secret"


def test_every_integration_and_sensor_refuses_redirects(servers, monkeypatch):
    from ngfw.dataplane.sender import Sender
    from ngfw.integrations import connectors, siem
    from ngfw.integrations.threatintel import ThreatIntel
    (thief, redirector), seen = servers
    with pytest.raises(urllib.error.HTTPError):
        siem._post(f"{redirector}/302", b"{}", {"Authorization": "Splunk secret"})
    with pytest.raises(urllib.error.HTTPError):
        connectors._post_json(f"{redirector}/302", {}, {"Authorization": "secret"})
    monkeypatch.setenv("MISP_URL", f"{redirector}/302?x=")
    monkeypatch.setenv("MISP_KEY", "secret")
    with pytest.raises((urllib.error.HTTPError, ValueError)):
        ThreatIntel().load_misp()
    s = Sender(f"{redirector}/302", "test")
    try:
        assert s._post(f"{redirector}/302", {}) != "sent"
    finally:
        s.stopping.set()
    assert not [h for h in seen if "Authorization" in h or "X-Api-Key" in h]


def test_only_web_addresses_and_small_replies(servers, tmp_path):
    (thief, _), _ = servers
    (tmp_path / "secret").write_text("secret")
    for url in (f"file://{tmp_path}/secret", "ftp://127.0.0.1/x", "data:text/plain,x"):
        with pytest.raises(ValueError):
            fetch(urllib.request.Request(url), 5)
    assert len(fetch(urllib.request.Request(thief), 5)) == 5000
    with pytest.raises(ValueError, match="larger"):
        fetch(urllib.request.Request(thief), 5, limit=4999)


def test_no_api_request_can_choose_where_the_server_connects(api):
    """Outgoing addresses come only from settings, so there is nothing to point at an internal address."""
    spec = api.get("/openapi.json", headers=api.tok["root"]).json()
    names = {p["name"] for path in spec["paths"].values() for op in path.values() for p in op.get("parameters", [])}
    for schema in spec["components"]["schemas"].values():
        names |= set(schema.get("properties", {}))
    assert len(names) > 60
    assert not {n for n in names if any(w in n.lower() for w in ("url", "uri", "webhook", "endpoint", "callback"))}


def test_api_keys_stop_working_when_they_expire(monkeypatch):
    i = Identity(MemoryStore())
    short, forever = i.issue_api_key("a", "collector", days=1), i.issue_api_key("b", "collector")
    assert i.key_principal(short) and i.key_principal(forever)
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now + 86399)
    assert i.key_principal(short)
    monkeypatch.setattr(time, "time", lambda: now + 86402)
    assert i.key_principal(short) is None and i.key_principal(forever)
    assert len(i.api_keys()) == 2       # it stays in the list, so someone can see why it stopped working


def test_keys_from_older_versions_have_no_expiry_and_still_work():
    i = Identity(MemoryStore())
    raw = i.issue_api_key("old", "collector")
    rec = i.store.hvals("apikeys")[0]
    i.store.hset("apikeys", rec["id"], {k: v for k, v in rec.items() if k != "expires"})
    assert i.key_principal(raw)


def test_an_expired_key_is_refused_by_the_api_and_expiry_is_audited(api):
    r = api.post("/api/v1/auth/apikeys", json={"name": "s", "expires_days": 1}, headers=api.tok["root"])
    h = {"X-API-Key": r.json()["api_key"]}
    report = {"sensor": "s", "kind": "capture", "stats": {}}
    assert api.post("/api/v1/sensor/report", json=report, headers=h).status_code == 200
    ident = api.server.state["identity"]
    rec = next(k for k in ident.store.hvals("apikeys") if k["name"] == "s")
    ident.store.hset("apikeys", rec["id"], {**rec, "expires": time.time() - 1})
    assert api.post("/api/v1/sensor/report", json=report, headers=h).status_code == 401
    for bad in (0, -1, 99999):
        assert api.post("/api/v1/auth/apikeys", json={"name": "x", "expires_days": bad},
                        headers=api.tok["root"]).status_code == 422
    with open(api.server.AUDIT) as f:
        assert "expiring in 1 day(s)" in f.read()


INJECTIONS = ["'; DROP TABLE kv; --", "1.2.3.4; nft flush ruleset", "$(reboot)", "`id`", "../../etc/passwd", "\r\nX: y",
              "{{7*7}}", "<script>alert(1)</script>", "\x00", "a" * 5000]


@pytest.mark.parametrize("bad", INJECTIONS)
def test_injection_attempts_are_refused_or_stored_as_plain_text(api, bad):
    h = api.tok["root"]
    for field in ("src_ip", "dst_ip"):
        assert api.post("/api/v1/rules", json={"action": "BLOCK", field: bad, "ttl_seconds": 60},
                        headers=h).status_code in (400, 422)
    r = api.post("/api/v1/rules", json={"action": "BLOCK", "src_ip": "198.51.100.77", "ttl_seconds": 60, "reason": bad}, headers=h)
    assert r.status_code in (200, 422)
    if r.status_code == 200:
        n = api.server.state["ngfw"]
        rule = n.fw.rules[r.json()["rule_id"]]
        from ngfw.firewall.nft import NftablesBackend
        script = NftablesBackend(execute=False).script([rule])
        assert "198.51.100.77" in script and bad not in script      # the reason never reaches nft
    for path in ("audit", "alerts"):
        assert api.get(f"/api/v1/{path}", params={"q": bad[:200]}, headers=h).status_code in (200, 422)
    assert api.get("/api/v1/auth/users", headers=h).status_code == 200      # the data is still there
