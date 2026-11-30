"""Disk, database, backup and certificate failures, with real files."""
import os
import sqlite3
import threading
import time

import pytest

from ngfw import backup, maintenance
from ngfw.audit import AuditLog
from ngfw.firewall.enforcer import Enforcer, Rule
from ngfw.state.store import SQLiteStore

POLICY = "config/policy.yaml"
KEY = "k" * 40
SMALL = os.getenv("CS_SMALL_DISK")      # a tiny real filesystem, provided by scripts/failure_lab.sh
needs_small_disk = pytest.mark.skipif(not SMALL, reason="BLOCKED BY ENVIRONMENT: run scripts/failure_lab.sh")


# ------------------------------------------------------------------ audit log
def test_records_wait_in_order_and_are_written_when_writing_works_again(tmp_path, monkeypatch):
    log = AuditLog(str(tmp_path / "a.jsonl"), KEY)
    log.append({"n": 0})
    real = os.write

    def full(fd, data):         # writes half of it, as a filling disk can, and then fails
        real(fd, data[:len(data) // 2])
        raise OSError(28, "No space left on device")
    monkeypatch.setattr("ngfw.audit.os.write", full)
    assert [log.append({"n": n}) for n in range(1, 4)] == ["", "", ""]
    s = log.status()
    assert (s["healthy"], s["waiting"], s["lost"]) == (False, 3, 0) and "No space" in s["error"]
    assert AuditLog.verify(log.path, KEY)["records_checked"] == 1       # no partial record was left
    monkeypatch.setattr("ngfw.audit.os.write", real)
    assert log.append({"n": 4})
    assert [r["record"]["n"] for r in log._iter()] == [0, 1, 2, 3, 4]
    assert log.status()["healthy"] and AuditLog.verify(log.path, KEY)["valid"]


def test_a_failed_head_update_never_duplicates_a_record(tmp_path, monkeypatch):
    """Found by the real full-disk test: the record was saved, but the small .head file was not."""
    log = AuditLog(str(tmp_path / "a.jsonl"), KEY)
    real = log._write_head
    monkeypatch.setattr(log, "_write_head", lambda: (_ for _ in ()).throw(OSError(28, "No space left")))
    for n in range(4):
        log.append({"n": n})
    assert not log.status()["healthy"]
    monkeypatch.setattr(log, "_write_head", real)
    log.flush()
    assert [r["record"]["n"] for r in log._iter()] == [0, 1, 2, 3]
    assert log.status()["healthy"] and AuditLog.verify(log.path, KEY)["records_checked"] == 4
    log.flush()
    assert log.count == 4


def test_lost_records_are_counted_in_the_log_itself(tmp_path, monkeypatch):
    monkeypatch.setattr("ngfw.audit.BACKLOG", 5)
    log, real = AuditLog(str(tmp_path / "a.jsonl"), KEY), os.write
    monkeypatch.setattr("ngfw.audit.os.write", lambda *a: (_ for _ in ()).throw(OSError("disk")))
    for n in range(8):
        log.append({"n": n})
    assert log.status()["lost"] == 3 and not log.status()["healthy"]
    monkeypatch.setattr("ngfw.audit.os.write", real)
    log.flush()
    got = [r["record"] for r in log._iter()]
    assert got[0]["type"] == "audit_gap" and got[0]["lost_records"] == 3
    assert [r["n"] for r in got[1:]] == [3, 4, 5, 6, 7]
    assert log.status()["healthy"] and AuditLog.verify(log.path, KEY)["valid"]


@needs_small_disk
def test_a_real_full_disk(monkeypatch):
    path, filler = os.path.join(SMALL, "audit.jsonl"), os.path.join(SMALL, "filler")
    log = AuditLog(path, KEY)
    log.append({"n": 0})
    with open(filler, "wb", buffering=0) as f:
        for size in (4096, 256, 1):         # use every last byte
            try:
                while True:
                    f.write(b"x" * size)
            except OSError:
                pass
    for n in range(1, 60):
        log.append({"n": n, "pad": "y" * 300})
    assert log.status()["waiting"] > 0 and not log.status()["healthy"]
    os.unlink(filler)
    log.flush()
    assert log.status()["healthy"] and log.status()["lost"] == 0
    assert [r["record"]["n"] for r in log._iter()] == list(range(60))
    assert AuditLog.verify(path, KEY)["valid"]
    for name in os.listdir(SMALL):
        os.unlink(os.path.join(SMALL, name))


@needs_small_disk
def test_a_full_disk_does_not_leave_a_partial_backup(tmp_path):
    store, audit = SQLiteStore(str(tmp_path / "s.db")), AuditLog(str(tmp_path / "a.jsonl"))
    for i in range(400):
        store.hset("x", str(i), {"v": os.urandom(4000).hex()})      # about 3 MB, and cannot be compressed away
    out = os.path.join(SMALL, "backups")
    with pytest.raises(Exception, match="(?i)space|full"):
        backup.create(store, audit, POLICY, out)
    assert backup.listing(out) == [] and os.listdir(out) == []
    os.rmdir(out)


def test_api_readiness_fails_when_the_audit_log_cannot_be_written(api, monkeypatch):
    n = api.server.ngfw()
    n.housekeeping()
    assert api.get("/readyz").json()["audit_writable"] is True
    real = os.write
    monkeypatch.setattr("ngfw.audit.os.write", lambda *a: (_ for _ in ()).throw(OSError(28, "No space left")))
    r = api.post("/api/v1/rules", json={"action": "BLOCK", "src_ip": "198.51.100.1"}, headers=api.tok["root"])
    assert r.status_code == 200
    ready = api.get("/readyz")
    assert ready.status_code == 503 and ready.json()["audit_writable"] is False
    monkeypatch.setattr("ngfw.audit.os.write", real)
    n.housekeeping()
    assert api.get("/readyz").json()["audit_writable"] is True
    assert "RULE_CREATED" in open(api.server.AUDIT).read()      # recorded after all


# ------------------------------------------------------------------ database
def test_corrupt_state_stops_startup_instead_of_starting_empty(tmp_path):
    """Starting with no users, no rules and no emergency stop would be unsafe."""
    p = str(tmp_path / "s.db")
    with open(p, "wb") as f:
        f.write(os.urandom(8192))
    before = open(p, "rb").read()
    with pytest.raises(sqlite3.DatabaseError):
        SQLiteStore(p)
    assert open(p, "rb").read() == before       # the evidence is untouched


def test_damaged_rules_are_skipped_and_the_rest_still_load(tmp_path):
    store = SQLiteStore(str(tmp_path / "s.db"))
    good = Enforcer(store=store).add(Rule("BLOCK", src_ip="198.51.100.1"))
    store.hset("fw_rules", "r-deadbeef", {"action": "BLOCK; flush ruleset", "rule_id": "r-deadbeef"})
    assert [r["rule_id"] for r in Enforcer(store=SQLiteStore(store.path)).list()] == [good.rule_id]


def test_a_locked_database_keeps_the_rules_in_force_and_recovers(tmp_path):
    path = str(tmp_path / "s.db")
    store = SQLiteStore(path)
    store._db.execute("PRAGMA busy_timeout=200")
    fw = Enforcer(store=store, cache_ttl=0)
    fw.add(Rule("BLOCK", src_ip="198.51.100.1"))
    other = sqlite3.connect(path, isolation_level=None)
    other.execute("BEGIN EXCLUSIVE")
    r = fw.add(Rule("BLOCK", src_ip="198.51.100.2"))
    assert not fw.status()["healthy"] and "locked" in fw.status()["state_error"]
    assert fw.check("198.51.100.1", "10.0.0.1", 80) and fw.check("198.51.100.2", "10.0.0.1", 80)
    other.execute("ROLLBACK")
    fw.reconcile()
    assert fw.status()["healthy"]
    assert r.rule_id in {x["rule_id"] for x in SQLiteStore(path).hvals("fw_rules")}


# ------------------------------------------------------------------ a stuck model
def test_a_stuck_model_cannot_stop_rules_expiring(api):
    n = api.server.ngfw()
    n.fw.add(Rule("BLOCK", src_ip="198.51.100.1", ttl_seconds=1))
    release, holding = threading.Event(), threading.Event()

    def stuck():
        with n.process_lock:
            holding.set()
            release.wait(30)
    t = threading.Thread(target=stuck)
    t.start()
    holding.wait(5)
    try:
        time.sleep(1.5)
        with pytest.raises(TimeoutError, match="still being maintained"):
            n.housekeeping()
        assert n.fw.list() == []
        n.fw.emergency_disable()
        assert n.fw.suspended
    finally:
        release.set()
        t.join()
    n.housekeeping()


def test_a_failing_model_marks_traffic_uninspected_and_rules_still_work(api, monkeypatch):
    n = api.server.ngfw()
    monkeypatch.setattr(n.engine, "predict", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("model broke")))
    flow = {"src_ip": "198.51.100.20", "dst_ip": "10.20.0.1", "dst_port": 80, "outcome": "refused",
            "features": {"proto_tcp": 1, "fwd_pkts": 1, "syn_cnt": 1}}
    first = api.post("/api/v1/flows", json=[flow], headers=api.tok["collector"]).json()[0]
    assert (first["label"], first["action"]) == ("UNINSPECTED", "MONITOR")
    evs = api.post("/api/v1/flows", json=[{**flow, "dst_port": p} for p in range(1000, 1030)],
                   headers=api.tok["collector"]).json()
    assert any(e["label"] == "PORTSCAN" and e["action"] == "BLOCK" for e in evs)
    assert api.get("/api/v1/summary", headers=api.tok["viewer"]).json()["model_errors"] >= 1


# ------------------------------------------------------------------ scheduled backups
class Stub:
    """The parts of the product that Maintenance uses."""

    def __init__(self, tmp):
        self.audit, self.said = AuditLog(str(tmp / "a.jsonl")), []
        self.audit.append({"type": "x"})

    def record_admin(self, by, action, detail, severity="info"):
        self.said.append(action)


@pytest.fixture
def job(tmp_path, monkeypatch):
    monkeypatch.setenv("NGFW_BACKUP_EVERY_H", "1")
    monkeypatch.setenv("NGFW_BACKUP_KEEP", "2")
    monkeypatch.setenv("NGFW_MIN_FREE_MB", "0")
    store, folder = SQLiteStore(str(tmp_path / "s.db")), str(tmp_path / "b")
    return maintenance.Maintenance(Stub(tmp_path), store, POLICY, lambda: folder), folder, store


def age(folder, hours):
    for b in backup.listing(folder):
        p = os.path.join(folder, b["name"])
        os.utime(p, (b["created"] - hours * 3600,) * 2)


def test_backups_are_scheduled_verified_and_limited_but_manual_ones_are_kept(job):
    m, folder, store = job
    manual = os.path.basename(backup.create(store, m.ngfw.audit, POLICY, folder))
    for _ in range(4):
        m.run_once()
        m.run_once()                # not due again yet
        age(folder, 2)
        time.sleep(1.01)            # names have one-second precision
    rows = backup.listing(folder)
    assert sum(r["scheduled"] for r in rows) == 2 and manual in {r["name"] for r in rows}
    assert m.ngfw.said.count("BACKUP_CREATE") == 4 and m.ngfw.said.count("BACKUP_DELETE") == 2
    assert all(backup.verify(os.path.join(folder, r["name"])) for r in rows)


def test_a_failed_backup_is_reported_deletes_nothing_and_is_retried(job, monkeypatch):
    m, folder, _ = job
    m.run_once()
    age(folder, 2)
    kept, real = backup.listing(folder), backup.create
    monkeypatch.setattr(backup, "create", lambda *a, **k: (_ for _ in ()).throw(OSError("No space left")))
    now = time.time()
    for _ in range(3):
        m.run_once(now)
    assert m.checks()["scheduled_backups"] is False and m.ngfw.said.count("BACKUP_FAILED") == 1
    assert backup.listing(folder) == kept
    monkeypatch.setattr(backup, "create", real)
    m.run_once(now + 601)
    assert m.checks()["scheduled_backups"] is True and len(backup.listing(folder)) == 2


def test_a_future_dated_backup_does_not_stop_the_schedule(job):
    m, folder, _ = job
    m.run_once()
    age(folder, -1000)
    time.sleep(1.01)
    m.run_once()
    assert len(backup.listing(folder)) == 2


def test_low_disk_space_is_reported_once_and_recovers(job, monkeypatch):
    m, _, _ = job
    m.cfg["min_free_mb"] = 100
    for free, ok in ((50, False), (40, False), (500, True)):
        monkeypatch.setattr(maintenance, "free_mb", lambda p, free=free: free)
        m._disk()
        assert m.checks()["disk_space"] is ok
    assert m.ngfw.said == ["DISK_SPACE_LOW", "DISK_SPACE_OK"]


@pytest.mark.parametrize("name,value", [("NGFW_BACKUP_EVERY_H", "often"), ("NGFW_BACKUP_EVERY_H", "-1"),
                                        ("NGFW_BACKUP_KEEP", "0"), ("NGFW_MIN_FREE_MB", "nan")])
def test_bad_maintenance_settings_are_refused(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=name):
        maintenance.settings()


# ------------------------------------------------------------------ certificates
def make_cert(path, start_days, end_days):
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key, now = ec.generate_private_key(ec.SECP256R1()), dt.datetime.now(dt.timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test.local")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now + dt.timedelta(days=start_days))
            .not_valid_after(now + dt.timedelta(days=end_days)).sign(key, hashes.SHA256()))
    with open(path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


@pytest.mark.parametrize("days,status,ready", [((-100, -1), "expired", False), ((-1, 10), "expiring_soon", True),
                                               ((-1, 300), "ok", True), ((5, 300), "not_yet_valid", False)])
def test_certificate_dates_are_checked(job, tmp_path, days, status, ready):
    m, _, _ = job
    m.cfg["cert"] = str(tmp_path / "c.pem")
    make_cert(m.cfg["cert"], *days)
    now = time.time()
    m._certificate(now)
    m._certificate(now + 3601)
    assert m.cert["status"] == status and m.checks()["certificate"] is ready
    assert m.ngfw.said.count("CERTIFICATE_PROBLEM") == (status != "ok") or now % 86400 > 86400 - 3601


def test_an_unreadable_certificate_is_a_problem_not_a_pass(job, tmp_path):
    m, _, _ = job
    for path, content in (("missing.pem", None), ("junk.pem", "not a certificate")):
        m.cfg["cert"], m._cert_checked = str(tmp_path / path), 0.0
        if content:
            (tmp_path / path).write_text(content)
        m._certificate(time.time())
        assert m.cert["status"] == "unreadable" and m.checks()["certificate"] is False
