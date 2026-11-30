"""Signing in, sessions, tokens, lockout, CSRF and WebSocket access."""
import base64
import json
import time

import jwt
import pytest
from starlette.websockets import WebSocketDisconnect

from tests.conftest import CSRF, PW
from tests.helpers import PUBLIC, call, endpoints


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
