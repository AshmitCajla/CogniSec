"""Authentication, authorisation and API abuse. Each audit exploit has a regression test."""
import base64
import json
import re
import time

import jwt
import pytest
from starlette.websockets import WebSocketDisconnect

from tests.conftest import CSRF, PW

PUBLIC = {"/healthz", "/readyz", "/", "/attack", "/admin", "/api/v1/auth/token", "/authz/{path}"}
FLOW = {"src_ip": "10.10.1.5", "dst_ip": "10.20.0.10", "dst_port": 443, "features": {"fwd_pkts": 3}}


def endpoints(app):
    """Every registered (method, path), checked against a second, independent source."""
    from ngfw.api.routes import walk
    out = {(m, re.sub(r":path}", "}", path)) for path, r in walk(app.routes) for m in r.methods
           if m not in ("HEAD", "OPTIONS")}
    # FastAPI's own schema must not know about any route that the walk missed
    schema = {(m.upper(), p) for p, ops in app.openapi()["paths"].items() for m in ops if m != "head"}
    missed = {(m, p) for m, p in schema if (m, re.sub(r":path}", "}", p)) not in out}
    assert not missed, f"the route walk missed {missed}"
    return sorted(out)


def call(c, method, path, **kw):
    return c.request(method, re.sub(r"{[^}]+}", "x", path), **kw)


# --------------------------------------------------------------------- authentication
def test_every_route_needs_credentials(api):
    api.no_limits()
    eps = endpoints(api.app)
    assert len(eps) > 85                                   # guards against an incomplete walk
    for must in (("POST", "/api/v1/firewall/emergency-stop"), ("POST", "/api/v1/system/backups"),
                 ("GET", "/api/v1/system/logs"), ("PUT", "/api/v1/alerts/{flow_id}")):
        assert must in eps
    open_routes = [(m, p) for m, p in eps if p not in PUBLIC and call(api, m, p).status_code != 401]
    assert open_routes == []


def test_unknown_api_paths_are_denied_too(api):
    assert api.get("/api/v1/not-a-route").status_code == 401


def test_published_secret_and_tampered_tokens_fail(api):
    now = int(time.time())
    claims = {"sub": "root", "role": "admin", "exp": now + 600, "iss": "cognisecure", "jti": "x"}
    bad = [jwt.encode(claims, "dev-insecure-secret-change-me", algorithm="HS256"),
           api.tok["root"]["Authorization"][7:-4] + "AAAA", "garbage", ""]
    from ngfw.security import auth
    # built here, so secret scanners do not mistake this harmless token for a real one
    unsigned = ".".join(base64.urlsafe_b64encode(json.dumps(part).encode()).decode().rstrip("=")
                        for part in ({"alg": "none"}, {"sub": "root"})) + "."
    bad += [auth.make_token("root", "admin"),                            # valid signature, no session
            auth.make_token("root", "admin", -10, "x"),                  # expired
            unsigned]                  # alg=none
    assert [api.get("/api/v1/rules", headers={"Authorization": "Bearer " + t}).status_code for t in bad] \
        == [401] * len(bad)


def test_role_comes_from_the_account_not_the_token(api):
    ident = api.server.state["identity"]
    h = {"Authorization": "Bearer " + ident.start_session("viewer", "admin")}       # token claims admin
    assert api.get("/api/v1/auth/me", headers=h).json()["role"] == "viewer"
    assert api.get("/api/v1/auth/users", headers=h).status_code == 403


def test_logout_password_change_demotion_and_disable_end_sessions(api):
    api.no_limits()
    ident = api.server.state["identity"]

    def alive(h):
        return api.get("/api/v1/auth/me", headers=h).status_code == 200

    def new():
        return {"Authorization": "Bearer " + ident.start_session("analyst", "analyst")}
    a, b = new(), new()
    api.post("/api/v1/auth/logout", headers=a)
    assert not alive(a) and alive(b)                                     # concurrent sessions independent
    r = api.post("/api/v1/auth/password", headers=b, json={"current": PW, "new": "Another-Good-Pass-77"})
    assert r.status_code == 200 and not alive(b)
    assert ident.verify_user("analyst", PW) is None
    for patch in ({"role": "viewer"}, {"disabled": True}):
        h = new()
        assert alive(h)
        assert api.put("/api/v1/auth/users/analyst", headers=api.tok["root"], json=patch).status_code == 200
        assert not alive(h)


def test_idle_and_absolute_timeouts(api):
    ident, store = api.server.state["identity"], api.server.state["store"]
    for field, age in (("seen", ident.idle_ttl + 1), ("created", ident.session_ttl + 1)):
        from ngfw.security.auth import _claims
        tok = ident.start_session("viewer", "viewer")
        sid = _claims(tok)["jti"]
        s = store.hget("sessions", sid)
        store.hset("sessions", sid, {**s, field: time.time() - age})
        assert api.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok}"}).status_code == 401


def test_lockout_and_rate_limit_cannot_be_bypassed_by_headers(api):
    codes = [api.post("/api/v1/auth/token", json={"username": "viewer", "password": "bad"},
                      headers={"X-API-Key": str(i), "Authorization": str(i)}).status_code for i in range(14)]
    assert codes[:5] == [401] * 5 and codes[-1] == 429
    assert api.server.state["identity"].verify_user("viewer", PW) is None       # right password, still locked


def test_cookie_needs_csrf_header_and_is_hardened(api):
    r = api.post("/api/v1/auth/token", json={"username": "root", "password": PW})
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    body = {"action": "BLOCK", "src_ip": "198.51.100.7"}
    assert api.get("/api/v1/rules").status_code == 200
    assert api.post("/api/v1/rules", json=body).status_code == 401               # forged cross-site POST
    assert api.post("/api/v1/rules", json=body, headers=CSRF).status_code == 200


def test_weak_passwords_unknown_roles_and_last_admin(api):
    api.no_limits()
    h = api.tok["root"]
    for pw, role in (("short", "viewer"), ("aaaaaaaaaaaaaaaa", "viewer"), ("x1-newuser-Pass-9", "viewer"),
                     ("Good-Enough-Pass-1", "superadmin"), ("Good-Enough-Pass-1", "collector")):
        r = api.post("/api/v1/auth/users", headers=h, json={"username": "newuser", "password": pw, "role": role})
        assert r.status_code == 422, (pw, role)
    assert api.put("/api/v1/auth/users/root", headers=h, json={"role": "viewer"}).status_code == 422
    assert api.delete("/api/v1/auth/users/root", headers=h).status_code == 409


def test_restart_does_not_reset_a_changed_password(api):
    from ngfw.security.auth import Identity
    api.server.state["identity"].set_password("root", "Changed-By-Operator-5")
    again = Identity(store=api.server.state["store"])               # BOOTSTRAP_ADMIN is still set
    assert again.verify_user("root", "Changed-By-Operator-5") == "admin"
    assert again.verify_user("root", PW) is None


# ---------------------------------------------------------------------- authorisation
def test_each_role_on_every_route(api):
    """A change needs analyst or admin. Collectors reach only flow ingest and their own reports."""
    api.no_limits()
    own = {"/api/v1/auth/logout", "/api/v1/auth/password"}      # self-service for any signed-in user
    for m, p in endpoints(api.app):
        if p in PUBLIC or p in own:
            continue
        if p not in ("/api/v1/flows", "/api/v1/sensor/report"):
            assert call(api, m, p, headers=api.tok["collector"]).status_code == 403, (m, p)
        if m != "GET":
            assert call(api, m, p, headers=api.tok["viewer"]).status_code == 403, (m, p)


ADMIN_ONLY = [("POST", "/api/v1/rules"), ("PUT", "/api/v1/rules/{x}"), ("DELETE", "/api/v1/rules/{x}"),
              ("POST", "/api/v1/firewall/changes/{x}/rollback"), ("POST", "/api/v1/hosts/{x}/block"),
              ("POST", "/api/v1/hosts/{x}/trust"), ("POST", "/api/v1/hosts/{x}/untrust"),
              ("POST", "/api/v1/hosts/{x}/unblock"), ("DELETE", "/api/v1/hosts/{x}"),
              ("POST", "/api/v1/safety/mode"), ("GET", "/api/v1/auth/users"), ("POST", "/api/v1/auth/users"),
              ("PUT", "/api/v1/auth/users/{x}"), ("DELETE", "/api/v1/auth/users/{x}"),
              ("GET", "/api/v1/auth/apikeys"), ("POST", "/api/v1/auth/apikeys"),
              ("DELETE", "/api/v1/auth/apikeys/{x}"), ("PUT", "/api/v1/access/identities"),
              ("DELETE", "/api/v1/access/identities/{x}"), ("GET", "/api/v1/audit/export"),
              ("POST", "/api/v1/intel/refresh"), ("GET", "/api/v1/system/config"), ("GET", "/api/v1/system/logs"),
              ("GET", "/api/v1/system/backups"), ("POST", "/api/v1/system/backups"),
              ("GET", "/api/v1/system/backups/{x}"), ("POST", "/api/v1/firewall/emergency-stop"),
              ("POST", "/api/v1/firewall/resume")]


@pytest.mark.parametrize("method,path", ADMIN_ONLY)
def test_admin_routes_refuse_analysts(api, method, path):
    assert call(api, method, path, headers=api.tok["analyst"]).status_code == 403


def test_collector_can_ingest_and_viewer_cannot(api):
    assert api.post("/api/v1/flows", json=[FLOW], headers=api.tok["collector"]).status_code == 200
    assert api.post("/api/v1/flows", json=[FLOW], headers=api.tok["viewer"]).status_code == 403


def test_revoked_key_and_bad_key_fail_even_with_a_valid_token(api):
    h = api.tok["collector"]
    kid = api.get("/api/v1/auth/apikeys", headers=api.tok["root"]).json()[0]
    assert "hash" not in kid
    api.delete(f"/api/v1/auth/apikeys/{kid['id']}", headers=api.tok["root"])
    assert api.post("/api/v1/flows", json=[FLOW], headers=h).status_code == 401
    assert api.get("/api/v1/rules", headers={**api.tok["root"], "X-API-Key": "bad"}).status_code == 401


# -------------------------------------------------------------------------- websocket
def test_websocket_requires_auth_and_same_origin(api):
    for headers in ({}, {**api.tok["root"], "Origin": "https://evil.example"}):
        with pytest.raises(WebSocketDisconnect):
            with api.websocket_connect("/ws/events", headers=headers) as ws:
                ws.receive_json()
    with api.websocket_connect("/ws/events", headers={**api.tok["root"], "Origin": "http://testserver"}):
        pass


def test_open_websocket_closes_when_session_is_revoked(api):
    ident = api.server.state["identity"]
    h = {"Authorization": "Bearer " + ident.start_session("viewer", "viewer")}
    with api.websocket_connect("/ws/events", headers=h) as ws:
        ident.revoke_sessions("viewer")
        with pytest.raises(WebSocketDisconnect):
            for _ in range(50):
                ws.receive_json()


# ------------------------------------------------------------------------ input abuse
@pytest.mark.parametrize("field", ["src_ip", "dst_ip"])
@pytest.mark.parametrize("value", ["1.2.3.4 drop ; flush ruleset", "1.2.3.4\nflush ruleset", "$(id)", "' OR 1=1--",
                                   "<script>", "../../etc/passwd", "fe80::1%eth0", "", "10.0.0.0/8"])
def test_flow_addresses_must_be_addresses(api, field, value):
    r = api.post("/api/v1/flows", json=[{**FLOW, field: value}], headers=api.tok["collector"])
    assert r.status_code == 422


@pytest.mark.parametrize("body", [
    "not json", "{}", '[{"src_ip": "1.1.1.1"}]',
    '[{"src_ip":"1.1.1.1","dst_ip":"2.2.2.2","dst_port":70000}]',
    '[{"src_ip":"1.1.1.1","dst_ip":"2.2.2.2","dst_port":1,"features":{"fwd_pkts":NaN}}]',
    '[{"src_ip":"1.1.1.1","dst_ip":"2.2.2.2","dst_port":1,"features":{"fwd_pkts":1e999}}]',
    '[{"src_ip":"1.1.1.1","dst_ip":"2.2.2.2","dst_port":1,"ts":99999999999}]',
    '[{"src_ip":"1.1.1.1","dst_ip":"2.2.2.2","dst_port":1,"packet_sizes":[1],"packet_iats_ms":[-5]}]'])
def test_malformed_bodies_are_422_not_500(api, body):
    r = api.post("/api/v1/flows", content=body, headers={**api.tok["collector"], "Content-Type": "application/json"})
    assert r.status_code == 422 and "Traceback" not in r.text


def test_validation_errors_do_not_echo_the_input(api):
    r = api.post("/api/v1/auth/token", json={"username": ["bad"], "password": {"p": "S3cret-Typed-Here"}})
    assert r.status_code == 422 and "S3cret-Typed-Here" not in r.text


def test_mismatched_sequence_lengths_are_handled(api):
    f = {**FLOW, "packet_sizes": [10, 20, 30], "packet_iats_ms": [1]}
    assert api.post("/api/v1/flows", json=[f], headers=api.tok["collector"]).status_code == 200


def test_oversized_bodies_are_refused_with_and_without_a_length(api):
    big = b"[" + b" " * (9 * 1024 * 1024) + b"]"
    h = {**api.tok["collector"], "Content-Type": "application/json"}
    assert api.post("/api/v1/flows", content=big, headers=h).status_code == 413

    def chunks():
        for _ in range(9):
            yield b" " * 1024 * 1024
    assert api.post("/api/v1/flows", content=chunks(), headers=h).status_code == 413


@pytest.mark.parametrize("rule", [{"action": "BLOCK"}, {"action": "NUKE", "src_ip": "1.1.1.1"},
                                  {"action": "BLOCK", "src_ip": "0.0.0.0/0"}, {"action": "ISOLATE", "dst_ip": "1.1.1.1"},
                                  {"action": "BLOCK", "src_ip": "1.1.1.1", "dst_port": 0},
                                  {"action": "BLOCK", "src_ip": "1.1.1.1 ; flush ruleset"}])
def test_unsafe_rules_are_refused(api, rule):
    assert api.post("/api/v1/rules", json=rule, headers=api.tok["root"]).status_code == 422
    assert api.get("/api/v1/rules", headers=api.tok["root"]).json() == []


def test_headers_cors_and_no_secret_leakage(api):
    r = api.get("/healthz", headers={"Origin": "https://evil.example"})
    assert r.headers["x-frame-options"] == "DENY" and "script-src" not in r.headers["content-security-policy"]
    assert "access-control-allow-origin" not in r.headers
    for path in ("/api/v1/auth/users", "/api/v1/auth/apikeys", "/api/v1/auth/me"):
        text = api.get(path, headers=api.tok["root"]).text
        assert "$2b$" not in text and '"hash"' not in text


def test_path_traversal_is_not_served(api):
    for p in ("/assets/../../config/policy.yaml", "/assets/%2e%2e/%2e%2e/config/policy.yaml"):
        assert "segment_matrix" not in api.get(p).text


# ------------------------------------------------------------------ zero trust and SOAR
def test_claimed_role_is_ignored_and_unknown_subjects_are_denied(api):
    api.no_limits()
    h, root = api.tok["analyst"], api.tok["root"]
    jit = {"user": "mallory", "role": "admin", "resource": "customer-db", "actions": ["admin"],
           "justification": "please"}
    acc = {"user": "mallory", "role": "admin", "device": "laptop", "resource": "payroll-app", "mfa_passed": True}
    assert api.post("/api/v1/access/jit", json=jit, headers=h).json()["status"] == "REVOKED"
    assert api.post("/api/v1/access/evaluate", json=acc, headers=h).json()["decision"] == "DENY"
    # known identity with a lower role: the claimed admin role still does not count
    api.put("/api/v1/access/identities", json={"user": "mallory", "role": "employee"}, headers=root)
    assert api.post("/api/v1/access/jit", json=jit, headers=h).json()["status"] == "REVOKED"
    # real role, but the device has no posture record
    api.put("/api/v1/access/identities", json={"user": "mallory", "role": "finance"}, headers=root)
    d = api.post("/api/v1/access/evaluate", json=acc, headers=h).json()
    assert d["decision"] == "DENY" and "no posture record" in " ".join(d["reasons"])
    api.post("/api/v1/posture", json=[{"device": "laptop", "compliant": True}], headers=h)
    d = api.post("/api/v1/access/evaluate", json=acc, headers=h).json()
    assert d["decision"] == "ALLOW"
    # trusted -> untrusted: losing compliance ends the live session
    r = api.post("/api/v1/posture", json=[{"device": "laptop", "compliant": False}], headers=h).json()
    assert r["sessions_ended"] == [d["session_id"]]


def test_unknown_jit_resource_or_grant_is_an_error_not_a_crash(api):
    h = api.tok["analyst"]
    body = {"user": "a", "resource": "nope", "actions": ["read"], "justification": "test"}
    assert api.post("/api/v1/access/jit", json=body, headers=h).status_code == 422
    assert api.post("/api/v1/access/jit/nope/approve", headers=h).status_code == 422


def test_ext_authz_ignores_identity_headers_from_untrusted_callers(api, monkeypatch):
    spoof = {"x-user": "m", "x-role": "admin", "x-mfa": "true"}
    assert api.get("/authz/git", headers=spoof).status_code == 403
    monkeypatch.setenv("NGFW_PEP_TOKEN", "p" * 32)
    assert api.get("/authz/git", headers={**spoof, "x-cs-pep-token": "wrong"}).status_code == 403
    r = api.get("/authz/git", headers={**spoof, "x-cs-pep-token": "p" * 32})
    assert r.status_code == 403 and "unknown or disabled" in r.headers["x-cs-reason"]   # believed, then denied


def pending(api, ip="10.10.1.9"):
    n = api.server.ngfw()
    n.safety.mode = "assisted"
    _, pa = n.safety.decide("isolate_internal_host", {"ttl": 60},
                            {"src_ip": ip, "dst_ip": "8.8.4.4", "label": "BOTNET_C2", "playbook_id": "PB-04"})
    return n, pa


def test_rejected_and_executed_approvals_cannot_run_again(api):
    h = api.tok["analyst"]
    n, pa = pending(api)
    assert api.post(f"/api/v1/approvals/{pa.id}/reject", headers=h).status_code == 200
    assert api.post(f"/api/v1/approvals/{pa.id}/approve", headers=h).status_code == 409
    assert n.fw.list() == []
    n, pa = pending(api, "10.10.1.10")
    assert api.post(f"/api/v1/approvals/{pa.id}/approve", headers=h).json()["status"] == "executed"
    assert api.post(f"/api/v1/approvals/{pa.id}/approve", headers=h).status_code == 409
    assert len(n.fw.list()) == 1


def test_soar_cannot_call_arbitrary_methods(api):
    n = api.server.ngfw()
    for name in ("rule", "__init__", "run", "nonexistent"):
        with pytest.raises(ValueError):
            n.soar.execute(name, {}, None, {})


def scan(n=30, src="203.0.113.50"):
    return [{"src_ip": src, "dst_ip": "10.20.0.10", "dst_port": p,
             "features": {"proto_tcp": 1, "fwd_pkts": 1, "syn_cnt": 1}} for p in range(1, n)]


def test_shadow_mode_records_but_never_enforces(api):
    n = api.server.ngfw()
    assert api.post("/api/v1/safety/mode?mode=shadow", headers=api.tok["root"]).status_code == 200
    evs = api.post("/api/v1/flows", json=scan(), headers=api.tok["collector"]).json()
    hits = [e for e in evs if e.get("detector") == "portscan"]
    assert hits and all(e["enforcement"] == "suppressed" for e in hits)
    assert n.fw.list() == [] and n.summary()["blocked"] == 0
    # shadow -> assisted: the same behaviour is now acted on
    api.post("/api/v1/safety/mode?mode=assisted", headers=api.tok["root"])
    api.post("/api/v1/flows", json=scan(), headers=api.tok["collector"])
    assert [r["src_ip"] for r in n.fw.list()] == ["203.0.113.50"]


def test_protections_respect_guardrails(api):
    n = api.server.ngfw()
    api.post("/api/v1/flows", json=scan(src="10.30.0.10"), headers=api.tok["collector"])    # protected database
    assert n.fw.list() == [] and n.summary()["suppressed"] > 0


# ------------------------------------------------------------- rules, audit, lifecycle
def test_every_admin_change_is_audited(api):
    api.no_limits()
    n, h = api.server.ngfw(), api.tok["root"]
    rid = api.post("/api/v1/rules", json={"action": "BLOCK", "src_ip": "198.51.100.9"}, headers=h).json()["rule_id"]
    api.delete(f"/api/v1/rules/{rid}", headers=h)
    for op in ("block", "unblock", "trust", "untrust"):
        assert api.post(f"/api/v1/hosts/198.51.100.8/{op}", headers=h).status_code == 200
    api.delete("/api/v1/hosts/198.51.100.8", headers=h)
    api.post("/api/v1/safety/mode?mode=shadow", headers=h)
    api.post("/api/v1/auth/users", json={"username": "bob", "password": "Good-Enough-Pass-1"}, headers=h)
    api.post("/api/v1/auth/token", json={"username": "bob", "password": "wrong"})
    actions = {r["action"] for r in n.audit.search(kind="admin", limit=500)}
    assert {"RULE_CREATED", "RULE_DELETED", "BLOCK", "UNBLOCK", "TRUST", "UNTRUST", "FORGET", "SAFETY_MODE",
            "USER_CREATE", "LOGIN_FAILED"} <= actions
    v = api.get("/api/v1/audit/verify", headers=h).json()
    assert v["valid"] and v["keyed"]
    assert "Good-Enough-Pass-1" not in open(n.audit.path).read()


def test_edit_and_rollback_restore_the_previous_rule(api):
    api.no_limits()
    h = api.tok["root"]

    def rules():
        return [(r["action"], r["src_ip"], r["ttl_seconds"])
                for r in api.get("/api/v1/rules", headers=h).json()]

    def undo():
        cid = api.get("/api/v1/firewall/changes", headers=h).json()[0]["id"]
        assert api.post(f"/api/v1/firewall/changes/{cid}/rollback", headers=h).status_code == 200
    body = {"action": "BLOCK", "src_ip": "198.51.100.20", "ttl_seconds": 600}
    rid = api.post("/api/v1/rules", json=body, headers=h).json()["rule_id"]
    new = api.put(f"/api/v1/rules/{rid}", json={**body, "action": "RATE_LIMIT"}, headers=h).json()
    assert rules() == [("RATE_LIMIT", "198.51.100.20", 600)]
    undo()
    assert rules() == [("BLOCK", "198.51.100.20", 600)]
    # a shorter expiry must really shorten it
    rid = api.get("/api/v1/rules", headers=h).json()[0]["rule_id"]
    api.put(f"/api/v1/rules/{rid}", json={**body, "ttl_seconds": 60}, headers=h)
    assert rules() == [("BLOCK", "198.51.100.20", 60)]
    rid = api.get("/api/v1/rules", headers=h).json()[0]["rule_id"]
    api.delete(f"/api/v1/rules/{rid}", headers=h)
    undo()
    assert rules() == [("BLOCK", "198.51.100.20", 60)] and new


def test_rules_expire_without_the_simulator(api):
    api.post("/api/v1/rules", json={"action": "BLOCK", "src_ip": "198.51.100.30", "ttl_seconds": 1},
             headers=api.tok["root"])
    deadline = time.time() + 10
    while api.server.state["store"]._q("SELECT 1 FROM kv WHERE ns='fw_rules'"):      # the row itself must go
        assert time.time() < deadline, "housekeeping did not run"
        time.sleep(0.5)
    assert not api.server.state["sim"].running


def test_readiness_reports_enforcement_failure_and_recovery(api):
    n = api.server.ngfw()

    def wait(code):
        deadline = time.time() + 10
        while api.get("/readyz").status_code != code:
            assert time.time() < deadline, api.get("/readyz").text
            time.sleep(0.3)
    wait(200)
    real, n.store.hvals = n.store.hvals, lambda ns: (_ for _ in ()).throw(ConnectionError("down"))
    wait(503)
    n.store.hvals = real
    wait(200)


def test_csv_export_neutralises_formulas(api):
    n = api.server.ngfw()
    n.record_admin("=HYPERLINK(1)", "X", "\t=cmd")
    r = api.get("/api/v1/audit/export?format=csv", headers=api.tok["root"])
    assert r.status_code == 200 and ",=HYPERLINK" not in r.text and "'=HYPERLINK" in r.text
