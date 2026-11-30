import pytest

PW = "Correct-Horse-9-Battery"
CSRF = {"X-CogniSecure": "1"}


@pytest.fixture
def api(tmp_path, monkeypatch):
    """The real application with authentication on, durable state and the shipped model."""
    for k in ("AUTH_DISABLED", "JWT_SECRET", "NGFW_ENV", "NGFW_PEP_TOKEN", "NGFW_METRICS_TOKEN", "CORS_ORIGINS"):
        monkeypatch.delenv(k, raising=False)
    for k, v in {"SIM_AUTOSTART": "0", "BOOTSTRAP_ADMIN": f"root:{PW}", "NGFW_STATE": "sqlite",
                 "NGFW_STATE_PATH": str(tmp_path / "s.db"), "NGFW_AUDIT": str(tmp_path / "audit.jsonl"),
                 "NGFW_AUDIT_KEY": "k" * 40}.items():
        monkeypatch.setenv(k, v)
    import importlib

    from fastapi.testclient import TestClient

    import ngfw.api.server as server
    importlib.reload(server)
    with TestClient(server.app) as c:
        c.server = server
        ident = server.state["identity"]
        for role in ("viewer", "analyst"):
            ident.create_user(role, PW, role)
        c.tok = {u: {"Authorization": "Bearer " + ident.start_session(u, r)}
                 for u, r in (("root", "admin"), ("viewer", "viewer"), ("analyst", "analyst"))}
        c.tok["collector"] = {"X-API-Key": ident.issue_api_key("sensor", "collector")}
        # role tests must not be hidden behind 429s; rate limiting has its own test
        c.no_limits = lambda: monkeypatch.setattr("ngfw.security.ratelimit.TokenBucket.allow", lambda *a, **k: True)
        yield c
