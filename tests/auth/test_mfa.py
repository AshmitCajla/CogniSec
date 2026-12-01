"""Two-step sign-in, including how an attacker might try to get around it."""
import base64
import time

import pytest

from ngfw.security import mfa
from ngfw.security.auth import MAX_FAILURES, Identity, validate_startup
from ngfw.state.store import MemoryStore, SQLiteStore
from tests.conftest import PW
from tests.helpers import endpoints

KEY = "m" * 40


@pytest.fixture(autouse=True)
def key(monkeypatch):
    monkeypatch.setenv("NGFW_MFA_KEY", KEY)
    monkeypatch.delenv("NGFW_REQUIRE_MFA", raising=False)


def code(secret, steps=0):
    raw = base64.b32decode(secret) if isinstance(secret, str) else secret
    return mfa.totp(raw, int(time.time() // mfa.STEP) + steps)


@pytest.fixture(params=["memory", "sqlite"])
def ident(request, tmp_path):
    i = Identity(MemoryStore() if request.param == "memory" else SQLiteStore(str(tmp_path / "s.db")))
    i.create_user("root", PW, "admin")
    return i


def enrol(i, user="root"):
    secret = i.mfa.begin(user)["secret"]
    return secret, i.mfa.confirm(user, code(secret, -1))        # leaves the current and next codes unused


def test_rfc_6238_vectors():
    secret = b"12345678901234567890"
    for t, want in ((59, "287082"), (1111111109, "081804"), (1111111111, "050471"), (1234567890, "005924"),
                    (2000000000, "279037"), (20000000000, "353130")):
        assert mfa.totp(secret, t // 30) == want


def test_password_alone_is_not_enough_and_codes_work_once(ident):
    secret, _ = enrol(ident)
    assert ident.sign_in("root", PW)[:2] == ("mfa_needed", None)
    assert ident.sign_in("root", "Wrong-Password-11", code(secret))[0] == "refused"     # says nothing about MFA
    c = code(secret)
    assert ident.sign_in("root", PW, f" {c[:3]} {c[3:]} ") == ("ok", "admin", "totp")
    assert ident.sign_in("root", PW, c)[0] == "refused"                                 # replayed
    assert ident.sign_in("root", PW, code(secret, 1))[0] == "ok"                        # a newer one works
    assert ident.sign_in("root", PW, c)[0] == "refused"                                 # and older ones never do again


def test_old_future_and_malformed_codes_are_refused(ident):
    secret, _ = enrol(ident)
    for bad in (code(secret, -3), code(secret, 3), "", "12345", "1234567", "abcdef", "１２３４５６", "0" * 32, "'; --", "\0" * 6):
        assert ident.mfa.verify("root", bad) is None, bad


def test_guessing_codes_locks_the_account_even_with_the_right_password(ident):
    secret, _ = enrol(ident)
    for _ in range(MAX_FAILURES):
        assert ident.sign_in("root", PW)[0] == "mfa_needed"     # must not reset the count
        wrong = next(c for c in ("000000", "111111", "222222", "333333")
                     if c not in {code(secret, k) for k in range(-2, 3)})
        assert ident.sign_in("root", PW, wrong)[0] == "refused"
    assert ident.sign_in("root", PW, code(secret))[0] == "refused" and ident.sign_in("root", PW)[0] == "refused"


def test_recovery_codes_are_hashed_single_use_and_replaceable(ident):
    _, codes = enrol(ident)
    assert len(set(codes)) == mfa.RECOVERY_CODES and not any(c in str(ident.mfa.record("root")) for c in codes)
    assert ident.sign_in("root", PW, codes[0].upper()) == ("ok", "admin", "recovery")
    assert ident.sign_in("root", PW, codes[0])[0] == "refused"
    new = ident.mfa.replace_recovery_codes("root")
    assert ident.mfa.verify("root", codes[1]) is None and ident.mfa.verify("root", new[0]) == "recovery"


def test_secrets_are_encrypted_and_tied_to_the_user(ident):
    secret, codes = enrol(ident)
    rec = ident.mfa.record("root")
    assert secret not in str(rec) and base64.b32decode(secret) not in base64.b64decode(rec["secret"])
    ident.create_user("mallory", PW, "viewer")
    ident.store.hset("mfa", "mallory", {**rec, "user": "mallory"})      # copied to another account
    with pytest.raises(mfa.MfaError):
        ident.mfa.verify("mallory", code(secret))
    assert ident.sign_in("mallory", PW, code(secret))[0] == "refused"
    assert ident.mfa.verify("mallory", codes[0]) is None                # recovery codes are tied to the user too


@pytest.mark.parametrize("value", [None, "", "x" * 40, "short"])
def test_a_missing_or_changed_key_fails_closed_but_recovery_codes_work(ident, monkeypatch, value):
    secret, codes = enrol(ident)
    monkeypatch.delenv("NGFW_MFA_KEY") if value is None else monkeypatch.setenv("NGFW_MFA_KEY", value)
    assert ident.sign_in("root", PW)[0] == "mfa_needed"         # it is never skipped
    assert ident.sign_in("root", PW, code(secret))[0] == "refused"
    assert ident.sign_in("root", PW, codes[0])[0] == "ok"


def test_unfinished_setup_changes_nothing_and_deleted_users_leave_nothing(ident):
    secret = ident.mfa.begin("root")["secret"]
    assert ident.sign_in("root", PW)[0] == "ok"
    assert ident.mfa.confirm("root", "000000" if code(secret) != "000000" else "111111") is None
    assert not ident.mfa.enabled("root")
    assert len(ident.mfa.confirm("root", code(secret))) == 10
    for again in (lambda: ident.mfa.begin("root"), lambda: ident.mfa.confirm("root", code(secret, 1))):
        with pytest.raises(mfa.MfaError):
            again()
    ident.create_user("temp", PW, "viewer")
    enrol(ident, "temp")
    ident.delete_user("temp")
    ident.create_user("temp", PW, "viewer")
    assert ident.sign_in("temp", PW)[0] == "ok"


def test_settings_are_checked_and_mistakes_do_not_turn_it_off(monkeypatch):
    assert validate_startup() == []
    monkeypatch.setenv("NGFW_REQUIRE_MFA", "admins")
    assert mfa.required_for("viewer") and any("NGFW_REQUIRE_MFA" in p for p in validate_startup())
    for policy, roles in (("off", set()), ("admin", {"admin"}), ("all", {"viewer", "analyst", "admin"})):
        monkeypatch.setenv("NGFW_REQUIRE_MFA", policy)
        assert {r for r in ("viewer", "analyst", "admin") if mfa.required_for(r)} == roles
    monkeypatch.setenv("NGFW_MFA_KEY", "short")
    assert any("NGFW_MFA_KEY" in p for p in validate_startup())
    monkeypatch.setenv("NGFW_MFA_KEY", KEY)
    monkeypatch.setenv("JWT_SECRET", KEY)
    assert any("different" in p for p in validate_startup())
    from ngfw.cli import build_config
    for mode, want in (("demo", "off"), ("monitor", "admin"), ("gateway", "admin"), ("host", "admin")):
        cfg = build_config(mode, "192.0.2.0/24", "/data")
        assert cfg["NGFW_REQUIRE_MFA"] == want and len(cfg["NGFW_MFA_KEY"]) == 64
        assert len({cfg["NGFW_MFA_KEY"], cfg["JWT_SECRET"], cfg["NGFW_AUDIT_KEY"]}) == 3


def test_a_user_can_have_only_so_many_sessions(ident):
    from ngfw.security.auth import _claims
    ident.max_sessions = 3
    tokens = []
    for _ in range(5):
        tokens.append(ident.start_session("root", "admin"))
        time.sleep(0.01)
    assert [ident.session_principal(_claims(t)) is not None for t in tokens] == [False, False, True, True, True]


# ------------------------------------------------------------------ through the API
def login(api, **body):
    r = api.post("/api/v1/auth/token", json={"username": "root", "password": PW, **body})
    api.cookies.clear()
    return r


def test_the_whole_journey_through_the_api(api):
    api.no_limits()
    h = api.tok["root"]
    other = {"Authorization": "Bearer " + login(api).json()["access_token"]}
    assert api.get("/api/v1/auth/mfa", headers=h).json() == {"enabled": False, "available": True, "required": False,
                                                              "recovery_codes_left": None}
    assert api.post("/api/v1/auth/mfa/setup", json={"password": "wrong"}, headers=h).status_code == 403
    secret = api.post("/api/v1/auth/mfa/setup", json={"password": PW}, headers=h).json()["secret"]
    codes = api.post("/api/v1/auth/mfa/enable", json={"code": code(secret, -1)}, headers=h).json()["recovery_codes"]
    assert api.get("/api/v1/rules", headers=h).status_code == 200
    assert api.get("/api/v1/rules", headers=other).status_code == 401       # it had used only a password
    r = login(api)
    assert r.status_code == 401 and r.headers["X-MFA-Required"] == "1" and "access_token" not in r.text
    assert "x-mfa-required" not in login(api, password="Wrong-Password-11").headers
    assert login(api, code=code(secret)).status_code == 200
    assert login(api, code=codes[0]).status_code == 200
    new = {"current": PW, "new": "Another-Phrase-5521"}
    assert api.post("/api/v1/auth/password", json=new, headers=h).status_code == 403        # needs a code
    assert api.post("/api/v1/auth/mfa/disable", json={"password": PW, "code": "000000"}, headers=h).status_code == 403
    assert api.post("/api/v1/auth/mfa/recovery-codes", json={"password": PW, "code": codes[1]}, headers=h).status_code == 200
    assert login(api, code=codes[2]).status_code == 401                     # replaced
    with open(api.server.AUDIT) as f:
        log = f.read()
    assert all(x in log for x in ("MFA_ENABLE", "MFA_RECOVERY_USED", "MFA_RECOVERY_CODES"))
    assert secret not in log and not any(c in log for c in codes)
    assert next(u for u in api.get("/api/v1/auth/users", headers=h).json() if u["username"] == "root")["mfa"] is True


def test_without_required_mfa_a_session_can_only_set_it_up(api, monkeypatch):
    api.no_limits()
    monkeypatch.setenv("NGFW_REQUIRE_MFA", "admin")
    h, allowed = api.tok["root"], {"/api/v1/auth/me", "/api/v1/auth/logout", "/api/v1/auth/mfa",
                                   "/api/v1/auth/mfa/setup", "/api/v1/auth/mfa/enable"}
    assert api.get("/api/v1/auth/me", headers=h).json()["must_set_up_mfa"] is True
    import re
    for m, p in endpoints(api.app):
        if p.startswith("/api/") and p not in allowed and p != "/api/v1/auth/token":
            r = api.request(m, re.sub(r"{[^}]+}", "x", p), headers=h)
            assert r.status_code == 403 and "two-step" in r.text, (m, p, r.status_code)
    for p in ("/metrics", "/docs", "/openapi.json"):
        assert api.get(p, headers=h).status_code == 403
    from starlette.websockets import WebSocketDisconnect
    with pytest.raises(WebSocketDisconnect), api.websocket_connect("/ws/events", headers=h):
        pass
    assert api.get("/api/v1/rules", headers=api.tok["viewer"]).status_code == 200       # not required for this role
    secret = api.post("/api/v1/auth/mfa/setup", json={"password": PW}, headers=h).json()["secret"]
    assert api.get("/api/v1/rules", headers=h).status_code == 403                       # not finished yet
    codes = api.post("/api/v1/auth/mfa/enable", json={"code": code(secret)}, headers=h).json()["recovery_codes"]
    assert api.get("/api/v1/rules", headers=h).status_code == 200
    r = api.post("/api/v1/auth/mfa/disable", json={"password": PW, "code": codes[0]}, headers=h)
    assert r.status_code == 409 and login(api, code=codes[0]).status_code == 200        # refused without using the code


def test_only_another_administrator_can_reset_it_and_it_ends_their_sessions(api):
    ident = api.server.state["identity"]
    enrol(ident, "analyst")
    for who in ("viewer", "analyst"):
        assert api.put("/api/v1/auth/users/analyst", json={"reset_mfa": True}, headers=api.tok[who]).status_code == 403
    assert api.put("/api/v1/auth/users/root", json={"reset_mfa": True}, headers=api.tok["root"]).status_code == 409
    assert api.put("/api/v1/auth/users/analyst", json={"reset_mfa": True}, headers=api.tok["root"]).status_code == 200
    assert not ident.mfa.enabled("analyst")
    assert api.get("/api/v1/rules", headers=api.tok["analyst"]).status_code == 401
    assert api.get("/api/v1/auth/mfa", headers=api.tok["collector"]).status_code == 403    # keys have none


def test_command_line_reset(tmp_path, monkeypatch, capsys):
    from ngfw import cli
    env = str(tmp_path / "x.env")
    path = str(tmp_path / "s.db")
    with open(env, "w") as f:
        f.write(f"NGFW_STATE=sqlite\nNGFW_STATE_PATH={path}\nNGFW_AUDIT={tmp_path / 'a.jsonl'}\nNGFW_MFA_KEY={KEY}\n")
    for k in ("NGFW_STATE", "NGFW_STATE_PATH", "NGFW_AUDIT"):
        monkeypatch.setenv(k, "")
    i = Identity(SQLiteStore(path))
    i.create_user("ann", PW, "admin")
    enrol(i, "ann")
    assert cli.main(["reset-mfa", "ann", "--env", env]) == 0 and "was reset" in capsys.readouterr().out
    assert Identity(SQLiteStore(path)).sign_in("ann", PW)[0] == "ok"
    with open(tmp_path / "a.jsonl") as f:
        assert "MFA_RESET" in f.read()
    assert cli.main(["reset-mfa", "nobody", "--env", env]) != 0
