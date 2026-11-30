"""The setup, check and recovery command line, run as a user would run it."""
import os
import stat
import subprocess
import sys

import pytest

from ngfw.cli import read_env

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PW = "Setup-Test-Phrase-42"


def cli(*args, stdin="", **env):
    clean = {k: v for k, v in os.environ.items()
             if not k.startswith("NGFW_") and k not in ("JWT_SECRET", "AUTH_DISABLED", "BOOTSTRAP_ADMIN")}
    return subprocess.run([sys.executable, "-W", "ignore", "-m", "ngfw.cli", *args], cwd=ROOT, input=stdin, text=True,
                          capture_output=True, env={**clean, "PYTHONDONTWRITEBYTECODE": "1", **env}, timeout=120)


@pytest.fixture
def made(tmp_path):
    env = str(tmp_path / "cs.env")
    r = cli("setup", "--yes", "--mode", "monitor", "--env", env, "--data", str(tmp_path / "data"),
            "--admin", "owner", "--password-stdin", stdin=PW + "\n")
    assert r.returncode == 0, r.stdout + r.stderr
    return env, r


def test_setup_is_safe_private_and_ready(made):
    env, r = made
    cfg = read_env(env)
    assert stat.S_IMODE(os.stat(env).st_mode) == 0o600
    assert cfg["NGFW_EXECUTE"] == "0" and cfg["NGFW_BACKEND"] == "dryrun" and cfg["NGFW_MODE"] == "shadow"
    assert cfg["NGFW_ENV"] == "prod" and len(cfg["JWT_SECRET"]) == 64 != cfg["NGFW_AUDIT_KEY"]
    assert "\nREADY" in r.stdout
    for secret in (PW, cfg["JWT_SECRET"], cfg["NGFW_AUDIT_KEY"]):
        assert secret not in r.stdout + r.stderr
    assert PW not in open(env).read()
    assert cli("validate", "--env", env).returncode == 0
    assert cli("doctor", "--env", env).returncode == 0


def test_setup_never_overwrites_and_never_enforces_without_confirmation(made, tmp_path):
    env, _ = made
    before = open(env).read()
    assert cli("setup", "--yes", "--mode", "demo", "--env", env, "--no-user").returncode == 2
    assert open(env).read() == before
    new = str(tmp_path / "gw.env")
    base = ["setup", "--yes", "--mode", "gateway", "--docker", "--no-user", "--env", new]
    for extra in (["--confirm-enforcement"],                            # no management network
                  ["--mgmt", "192.0.2.10"],                             # no confirmation
                  ["--mgmt", "0.0.0.0/0", "--confirm-enforcement"],     # would exempt all traffic
                  ["--mgmt", "x\nAUTH_DISABLED=1", "--confirm-enforcement"]):
        assert cli(*base, *extra).returncode == 2 and not os.path.exists(new), extra
    assert cli(*base, "--mgmt", "192.0.2.10", "--confirm-enforcement").returncode == 0
    cfg = read_env(new)
    assert cfg["NGFW_EXECUTE"] == "1" and cfg["NGFW_MODE"] == "shadow" and cfg["NGFW_FW_MODE"] == "forward"


def test_interactive_wizard_can_be_cancelled(tmp_path):
    env = str(tmp_path / "x.env")
    r = cli("setup", "--env", env, "--no-user", stdin="1\nadmin\nno\n")
    assert r.returncode == 1 and "Nothing was saved" in r.stdout and not os.path.exists(env)
    r = cli("setup", "--env", env, "--no-user", stdin="")                # input ended: no traceback
    assert r.returncode == 2 and "Traceback" not in r.stderr


def test_validate_reports_bad_settings(made):
    env, _ = made
    with open(env, "a") as f:
        f.write("NGFW_MODE=yolo\nJWT_SECRET=secret\nNGFW_PROTECTED_CIDRS=nope\n")
    os.chmod(env, 0o644)
    r = cli("validate", "--env", env)
    assert r.returncode == 1
    for text in ("NGFW_MODE", "JWT_SECRET", "NGFW_PROTECTED_CIDRS", "chmod 600"):
        assert text in r.stdout


def test_named_configuration_wins_over_the_environment(made, tmp_path):
    env, _ = made
    other = str(tmp_path / "other.db")
    assert cli("create-user", "second", "--env", env, "--password-stdin", stdin=PW + "\n",
               NGFW_STATE_PATH=other).returncode == 0
    from ngfw.security.auth import Identity
    from ngfw.state.store import SQLiteStore
    assert not os.path.exists(other)
    assert len(Identity(SQLiteStore(read_env(env)["NGFW_STATE_PATH"])).users()) == 2


def test_backup_restore_and_password_recovery(made, tmp_path):
    env, _ = made
    r = cli("backup", "--env", env)
    assert r.returncode == 0, r.stderr
    path = next(x for x in r.stdout.split() if x.endswith(".tar.gz"))
    assert cli("restore", path, "--env", env, "--verify-only").returncode == 0
    assert cli("reset-password", "owner", "--env", env, "--password-stdin", stdin="short\n").returncode == 2
    new = "Replacement-Phrase-77"
    assert cli("reset-password", "owner", "--env", env, "--password-stdin", stdin=new + "\n").returncode == 0
    from ngfw.security.auth import Identity
    from ngfw.state.store import SQLiteStore
    db = read_env(env)["NGFW_STATE_PATH"]
    assert Identity(SQLiteStore(db)).verify_user("owner", new) == "admin"
    assert cli("audit-verify", "--env", env).returncode == 0
    assert cli("restore", path, "--env", env, stdin="no\n").returncode == 1
    assert Identity(SQLiteStore(db)).verify_user("owner", new) == "admin"       # declining changed nothing
    assert cli("restore", path, "--env", env, "--yes").returncode == 0
    assert Identity(SQLiteStore(db)).verify_user("owner", PW) == "admin"


def test_emergency_stop_never_claims_success_without_a_firewall(made):
    env, _ = made
    r = cli("emergency-stop", "--env", env, PATH="/nonexistent")
    assert r.returncode == 1 and "could NOT be removed" in r.stdout and "Traceback" not in r.stderr
    assert "stays off" in r.stdout              # the stop was still recorded for running services
    assert "Emergency stop" in cli("doctor", "--env", env).stdout
    assert cli("resume", "--env", env, stdin="no\n").returncode == 1
    assert cli("resume", "--env", env, "--yes").returncode == 0
