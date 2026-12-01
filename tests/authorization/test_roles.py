"""What each role, and each kind of key, may do. Always checked on the server."""

import pytest

from tests.helpers import FLOW, PUBLIC, call, endpoints


# ---------------------------------------------------------------------- authorisation
def test_each_role_on_every_route(api):
    """A change needs analyst or admin. Collectors reach only flow ingest and their own reports."""
    api.no_limits()
    own = {"/api/v1/auth/logout", "/api/v1/auth/password"}      # self-service for any signed-in user
    mfa = {f"/api/v1/auth/mfa/{x}" for x in ("setup", "enable", "disable", "recovery-codes")}   # also, but not for keys
    assert mfa <= {p for _, p in endpoints(api.app)}
    for m, p in endpoints(api.app):
        if p in PUBLIC or p in own:
            continue
        if p in mfa:
            assert call(api, m, p, headers=api.tok["collector"]).status_code == 403, (m, p)
            assert call(api, m, p).status_code == 401, (m, p)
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
