"""Database upgrades, audit log rotation and interrupted restores, including sudden process deaths."""
import glob
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
import time

import pytest

from ngfw import audit as audit_module
from ngfw import backup
from ngfw.audit import AuditLog, segments
from ngfw.state import store as store_module
from ngfw.state.store import RESTORING, SCHEMA, MemoryStore, SchemaError, SQLiteStore

KEY = "k" * 40
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
POLICY = os.path.join(ROOT, "config", "policy.yaml")


def v1(path):
    """A database exactly as version 2.0.0-rc1 made it."""
    db = sqlite3.connect(path)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("CREATE TABLE kv (ns TEXT, k TEXT, v TEXT NOT NULL, exp REAL, PRIMARY KEY (ns, k))")
    db.execute("CREATE TABLE ctr (ns TEXT, k TEXT, n INTEGER NOT NULL, PRIMARY KEY (ns, k))")
    db.execute("INSERT INTO kv VALUES ('users', 'root', '{\"username\": \"root\"}', NULL)")
    db.execute("INSERT INTO ctr VALUES ('c', 'x', 7)")
    db.execute("PRAGMA user_version=1")
    db.commit()
    db.close()


def version(path):
    db = sqlite3.connect(path)
    try:
        return db.execute("PRAGMA user_version").fetchone()[0]
    finally:
        db.close()


def python(code, **env):
    return subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=120,
                          env={**os.environ, "NGFW_AUDIT_KEY": KEY, **env})


# ------------------------------------------------------------------------------ the database
def test_an_old_database_is_copied_then_upgraded_once(tmp_path):
    path = str(tmp_path / "s.db")
    v1(path)
    s = SQLiteStore(path)
    assert version(path) == SCHEMA and s.hget("users", "root") == {"username": "root"} and s.counters("c") == {"x": 7}
    assert s._q("SELECT 1 FROM sqlite_master WHERE name='kv_exp'")
    copies = glob.glob(path + ".before-schema-*")
    assert copies == [s.migrated_from] and version(copies[0]) == 1 and os.stat(copies[0]).st_mode & 0o777 == 0o600
    assert SQLiteStore(path).migrated_from is None and glob.glob(path + ".before-schema-*") == copies
    new = SQLiteStore(str(tmp_path / "new.db"))
    assert new.migrated_from is None and version(new.path) == SCHEMA


def test_a_newer_database_is_refused_and_unchanged(tmp_path):
    """rc1 reset any newer database's version to 1 just by opening it."""
    path = str(tmp_path / "s.db")
    v1(path)
    db = sqlite3.connect(path)
    db.execute(f"PRAGMA user_version={SCHEMA + 1}")
    db.close()
    with open(path, "rb") as f:
        before = f.read()
    with pytest.raises(SchemaError, match="newer version"):
        SQLiteStore(path)
    with open(path, "rb") as f:
        assert f.read() == before
    assert version(path) == SCHEMA + 1


def test_a_failed_upgrade_changes_nothing(tmp_path, monkeypatch):
    path = str(tmp_path / "s.db")
    v1(path)
    monkeypatch.setitem(store_module.MIGRATIONS, SCHEMA, ["CREATE TABLE half_done (x)", "THIS IS NOT SQL"])
    with pytest.raises(sqlite3.Error):
        SQLiteStore(path)
    db = sqlite3.connect(path)
    assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='half_done'").fetchall()
    db.close()
    assert version(path) == 1
    monkeypatch.undo()
    assert SQLiteStore(path).hget("users", "root") and version(path) == SCHEMA


def test_being_killed_during_an_upgrade_changes_nothing(tmp_path):
    path = str(tmp_path / "s.db")
    v1(path)
    r = python("import os, signal, sqlite3\n"
               "from ngfw.state import store\n"
               "class Stop(list):\n"
               "    def __iter__(self):\n"
               "        yield 'CREATE TABLE half_done (x)'\n"
               "        os.kill(os.getpid(), signal.SIGKILL)\n"
               f"store.MIGRATIONS[{SCHEMA}] = Stop([1])\n"
               f"store.SQLiteStore({path!r})")
    assert r.returncode == -9, r.stderr
    assert version(path) == 1
    s = SQLiteStore(path)
    assert s.hget("users", "root") and not s._q("SELECT 1 FROM sqlite_master WHERE name='half_done'")


def test_several_processes_can_start_together(tmp_path):
    path = str(tmp_path / "s.db")
    v1(path)
    code = f"from ngfw.state.store import SQLiteStore\ns = SQLiteStore({path!r})\nprint(s.claim('t', 'once', 60))"
    ps = [subprocess.Popen([sys.executable, "-c", code], cwd=ROOT, stdout=subprocess.PIPE, text=True) for _ in range(5)]
    out = [p.communicate(timeout=120)[0].strip() for p in ps]
    assert sorted(out) == ["False"] * 4 + ["True"], out     # a claim is given to only one process
    assert version(path) == SCHEMA and SQLiteStore(path).hget("users", "root")


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_claims_are_single_and_expire(tmp_path, kind):
    s = MemoryStore() if kind == "memory" else SQLiteStore(str(tmp_path / "s.db"))
    got = []
    ts = [threading.Thread(target=lambda: got.append(s.claim("n", "k", 60))) for _ in range(20)]
    [t.start() for t in ts], [t.join() for t in ts]
    assert got.count(True) == 1
    assert s.claim("n", "short", 1) and not s.claim("n", "short", 1)
    time.sleep(1.1)
    assert s.claim("n", "short", 60)


# ------------------------------------------------------------------------------ the audit log
def make_log(tmp_path, n=60, size=1500):
    log = AuditLog(str(tmp_path / "audit.jsonl"), KEY)
    log.max_bytes = size
    for i in range(n):
        log.append({"type": "t", "n": i})
    return log


def numbers(log):
    return [r["record"]["n"] for r in log._iter() if r["record"]["type"] == "t"]


def test_rotation_keeps_one_chain_that_can_be_searched_and_reopened(tmp_path):
    log = make_log(tmp_path)
    closed = segments(log.path)
    assert len(closed) >= 3 and all(os.path.getsize(p) < 3000 for p in closed.values())
    v = AuditLog.verify(log.path, KEY)
    assert v["valid"] and v["complete"] and v["records_checked"] == 60 + len(closed) and v["files"] == len(closed) + 1
    assert not AuditLog.verify(log.path, "another-key")["valid"]
    assert [r["n"] for r in log.search(kind="t", limit=45)] == list(range(59, 14, -1)) and log.find("n", "0")
    again = AuditLog(log.path, KEY)         # restarting does not need to read the old files
    assert (again.count, again.prev, again.segment) == (log.count, log.prev, log.segment)
    again.append({"type": "t", "n": 60})
    log.append({"type": "t", "n": 61})      # the first one notices what the second one wrote
    assert numbers(log) == list(range(62)) and AuditLog.verify(log.path, KEY)["valid"]


@pytest.mark.parametrize("damage", ["edit", "swap", "remove_middle", "remove_newest_closed", "remove_first",
                                    "cut_closed", "remove_current", "cut_current"])
def test_damage_to_any_file_is_detected(tmp_path, damage):
    log = make_log(tmp_path)
    closed = segments(log.path)
    a, b, last = closed[1], closed[2], closed[max(closed)]
    if damage == "edit":
        with open(a) as f:
            text = f.read()
        with open(a, "w") as f:
            f.write(text.replace('"n": 1}', '"n": 9}', 1))
    elif damage == "swap":
        os.rename(a, a + "x"), os.rename(b, a), os.rename(a + "x", b)
    elif damage.startswith("remove"):
        os.unlink({"remove_middle": b, "remove_newest_closed": last, "remove_first": a, "remove_current": log.path}[damage])
    else:
        target = a if damage == "cut_closed" else log.path
        with open(target) as f:
            lines = f.readlines()
        with open(target, "w") as f:
            f.writelines(lines[:-1])
    for partial in (False, True):
        v = AuditLog.verify(log.path, KEY, partial=partial)
        if partial and damage in ("remove_middle", "remove_newest_closed", "remove_first"):
            assert v["valid"] and not v["complete"] and v["missing_files"]      # says exactly what was not checked
        else:
            assert not v["valid"], (damage, partial, v)


def test_a_partial_check_still_finds_damage_in_the_rest(tmp_path):
    log = make_log(tmp_path)
    closed = segments(log.path)
    os.unlink(closed[1])
    with open(closed[3]) as f:
        lines = f.readlines()
    with open(closed[3], "w") as f:
        f.writelines(lines[1:])             # its opening record
    assert not AuditLog.verify(log.path, KEY, partial=True)["valid"]


@pytest.mark.parametrize("when", ["before_rename", "after_rename", "after_first_record"])
def test_being_killed_while_rotating_loses_nothing(tmp_path, when):
    log = make_log(tmp_path, n=3, size=10_000_000)
    r = python("import os, signal\n"
               "from ngfw import audit\n"
               f"log = audit.AuditLog({log.path!r})\n"
               "log.max_bytes = 1\n"
               "die = lambda: os.kill(os.getpid(), signal.SIGKILL)\n"
               "real, put = os.rename, log._put\n"
               f"when = {when!r}\n"
               "def rename(a, b):\n"
               "    if when == 'before_rename': die()\n"
               "    real(a, b)\n"
               "    if when == 'after_rename': die()\n"
               "def first(r):\n"
               "    put(r)\n"
               "    if r['type'] == 'audit_segment': die()\n"
               "os.rename, log._put = rename, first\n"
               "log.append({'type': 't', 'n': 99})")
    assert r.returncode == -9, r.stderr
    assert AuditLog.verify(log.path, KEY)["valid"]
    again = AuditLog(log.path, KEY)
    again.append({"type": "t", "n": 3})
    log.append({"type": "t", "n": 4})       # a process that was running all along
    assert numbers(again) == [0, 1, 2, 3, 4] and AuditLog.verify(log.path, KEY)["valid"]


def test_processes_rotating_at_the_same_time_make_one_chain(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    code = (f"import sys\nfrom ngfw.audit import AuditLog\nlog = AuditLog({path!r})\nlog.max_bytes = 2000\n"
            "for i in range(50): assert log.append({'type': 't', 'n': f'{sys.argv[1]}-{i}'})")
    ps = [subprocess.Popen([sys.executable, "-c", code, str(i)], cwd=ROOT, env={**os.environ, "NGFW_AUDIT_KEY": KEY})
          for i in range(4)]
    assert [p.wait(timeout=180) for p in ps] == [0] * 4
    log = AuditLog(path, KEY)
    assert sorted(numbers(log)) == sorted(f"{p}-{i}" for p in range(4) for i in range(50))
    assert len(segments(path)) > 5 and AuditLog.verify(path, KEY)["valid"]


def test_rotation_setting_and_disk_errors(tmp_path, monkeypatch):
    for bad in ("x", "-1", "0.1", "nan", "inf"):
        monkeypatch.setenv("NGFW_AUDIT_MAX_MB", bad)
        with pytest.raises(ValueError):
            audit_module.max_bytes()
    monkeypatch.setenv("NGFW_AUDIT_MAX_MB", "0")
    assert audit_module.max_bytes() == 0
    monkeypatch.delenv("NGFW_AUDIT_MAX_MB")
    log = make_log(tmp_path, n=3, size=1)

    def fail(*a):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(audit_module.os, "rename", fail)
    assert log.append({"type": "t", "n": 3}) == "" and not log.status()["healthy"]
    monkeypatch.undo()
    log.append({"type": "t", "n": 4})
    assert numbers(log) == [0, 1, 2, 3, 4] and AuditLog.verify(log.path, KEY)["valid"] and log.status()["healthy"]


def test_retention_covers_every_file_and_command_line_checks_them(tmp_path, capsys, monkeypatch):
    from ngfw import cli
    from ngfw.compliance.retention import RetentionPolicy, purge_expired
    log = make_log(tmp_path)
    out = purge_expired(log.path, RetentionPolicy("p"), str(tmp_path / "new" / "a.jsonl"), key=KEY)
    assert out["kept"] == 60 and numbers(AuditLog(out["output"], KEY)) == list(range(60))
    monkeypatch.setenv("NGFW_AUDIT_KEY", KEY)
    assert cli.main(["audit-verify", "--file", log.path]) == 0
    os.unlink(segments(log.path)[1])
    assert cli.main(["audit-verify", "--file", log.path]) == 1
    assert "000001" in capsys.readouterr().out
    assert cli.main(["audit-verify", "--file", log.path, "--partial"]) == 0
    assert "NOT COMPLETE" in capsys.readouterr().out


# ------------------------------------------------------------------------------ backup and restore
def site(tmp_path):
    s = SQLiteStore(str(tmp_path / "s.db"))
    s.hset("users", "root", {"username": "root"})
    log = make_log(tmp_path)
    return s, log, backup.create(s, log, POLICY, str(tmp_path / "backups"))


def test_backups_include_every_log_file_and_old_ones_are_set_aside(tmp_path):
    s, log, archive = site(tmp_path)
    in_backup = len(segments(log.path))
    for i in range(60, 120):
        log.append({"type": "t", "n": i})
    assert len(segments(log.path)) > in_backup
    backup.restore(archive, s.path, log.path)
    assert len(segments(log.path)) == in_backup and numbers(AuditLog(log.path, KEY)) == list(range(60))
    v = AuditLog.verify(log.path, KEY)
    assert v["valid"] and v["complete"]


def test_a_version_1_backup_can_be_restored_and_is_then_upgraded(tmp_path, monkeypatch):
    s, log, _ = site(tmp_path)
    old = str(tmp_path / "old.db")
    v1(old)

    def old_copy(dest):
        os.close(os.open(dest, os.O_CREAT | os.O_EXCL, 0o600))
        shutil.copyfile(old, dest)

    monkeypatch.setattr(s, "backup", old_copy)
    archive = backup.create(s, log, POLICY, str(tmp_path / "b1"))
    target = str(tmp_path / "t" / "s.db")
    backup.restore(archive, target, str(tmp_path / "t" / "audit.jsonl"))
    assert version(target) == 1 and SQLiteStore(target).hget("users", "root") and version(target) == SCHEMA


def restore_killed_at(archive, state, audit, step):
    return python("import os, signal\n"
                  "from ngfw import backup\n"
                  "n = [0]\n"
                  "def watch(real):\n"
                  "    def call(*a, **k):\n"
                  "        n[0] += not k\n"         # removing the temporary folder (dir_fd=) is not one of the steps
                  f"        if n[0] == {step}: os.kill(os.getpid(), signal.SIGKILL)\n"
                  "        return real(*a, **k)\n"
                  "    return call\n"
                  "os.rename, os.replace, os.unlink = watch(os.rename), watch(os.replace), watch(os.unlink)\n"
                  f"backup.restore({archive!r}, {state!r}, {audit!r})\n")


def test_a_restore_killed_at_any_step_is_detected_and_can_be_finished(tmp_path):
    blocked = finished = 0
    for step in range(1, 60):
        here = tmp_path / str(step)
        here.mkdir()
        s, log, archive = site(here)
        s.hset("settings", "enforcement", {"suspended": True})      # set after the backup: it must stay on
        s.hset("users", "late", {"username": "late"})
        s._db.close()
        r = restore_killed_at(archive, s.path, log.path, step)
        if r.returncode == 0:
            break
        assert r.returncode == -9, r.stderr
        if os.path.exists(s.path + RESTORING):
            blocked += 1
            with pytest.raises(SchemaError, match="interrupted"):
                SQLiteStore(s.path)
            backup.restore(archive, s.path, log.path)
        db = SQLiteStore(s.path)
        assert db.hget("users", "root") and db.hget("settings", "enforcement") == {"suspended": True}, step
        assert AuditLog.verify(log.path, KEY)["valid"], step
        kept = glob.glob(s.path + ".before-restore-*")
        if db.hget("users", "late") is None:
            assert kept         # the replaced database is still there
            finished += 1
        db._db.close()
    else:
        pytest.fail("the restore never finished")
    assert blocked >= 8 and finished >= 8


def test_an_emergency_stop_pressed_during_an_interrupted_restore_is_kept(tmp_path, monkeypatch, capsys):
    from ngfw import cli
    from ngfw.firewall.nft import NftablesBackend
    s, log, archive = site(tmp_path)
    s._db.close()
    assert restore_killed_at(archive, s.path, log.path, 4).returncode == -9
    with open(s.path + RESTORING) as f:
        assert json.load(f)["stopped"] is False
    monkeypatch.setattr(NftablesBackend, "teardown", lambda self: None)
    for k, v in {"NGFW_STATE": "sqlite", "NGFW_STATE_PATH": s.path, "NGFW_AUDIT": log.path, "NGFW_AUDIT_KEY": KEY}.items():
        monkeypatch.setenv(k, v)
    cli.main(["emergency-stop"])
    assert "will be on when the restore has finished" in capsys.readouterr().out
    backup.restore(archive, s.path, log.path)
    assert SQLiteStore(s.path).hget("settings", "enforcement") == {"suspended": True}
    (tmp_path / ("s.db" + RESTORING)).write_text("not json")        # unreadable counts as stopped
    assert backup.restore(archive, s.path, log.path)["emergency_stop"] is True
