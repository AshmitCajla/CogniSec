"""Backups, emergency stop, alert investigation and system endpoints."""
import io
import os
import tarfile

import pytest

from ngfw import backup
from ngfw.audit import AuditLog
from ngfw.firewall.enforcer import Enforcer, Rule
from ngfw.state.store import SQLiteStore

from .test_api_security import scan

POLICY = os.path.join(os.path.dirname(__file__), "..", "..", "config", "policy.yaml")
KEY = "k" * 40


def test_backup_disaster_and_restore(tmp_path):
    sp, ap = str(tmp_path / "live" / "s.db"), str(tmp_path / "live" / "audit.jsonl")
    store, log = SQLiteStore(sp), AuditLog(ap, KEY)
    Enforcer(store=store).add(Rule("BLOCK", src_ip="192.0.2.1", ttl_seconds=None))
    log.append({"n": 1})
    path = backup.create(store, log, POLICY, str(tmp_path / "b"))
    assert os.stat(path).st_mode & 0o777 == 0o600
    Enforcer(store=store).add(Rule("BLOCK", src_ip="192.0.2.2", ttl_seconds=None))      # after the backup
    log.append({"n": 2})
    store._db.close()
    out = backup.restore(path, sp, ap)
    fw = Enforcer(store=SQLiteStore(sp))
    assert [r["src_ip"] for r in fw.list()] == ["192.0.2.1"]
    v = AuditLog.verify(ap, KEY)
    assert v["valid"] and v["records_checked"] == 1
    assert out["previous_files"] and all(os.path.exists(p) for p in out["previous_files"])     # nothing lost


def _tar(path, name, data=b"x", kind=tarfile.REGTYPE):
    with tarfile.open(path, "w:gz") as t:
        info = tarfile.TarInfo(name)
        info.size, info.type, info.linkname = len(data) if kind == tarfile.REGTYPE else 0, kind, "/etc/passwd"
        t.addfile(info, io.BytesIO(data))


@pytest.mark.parametrize("attack", ["traversal", "absolute", "symlink", "garbage", "cut_short", "missing_manifest"])
def test_bad_backups_are_refused_and_change_nothing(tmp_path, attack):
    sp, ap = str(tmp_path / "s.db"), str(tmp_path / "audit.jsonl")
    store = SQLiteStore(sp)
    store.hset("ns", "k", {"v": 1})
    good = backup.create(store, AuditLog(ap, KEY), POLICY, str(tmp_path / "b"))
    bad = str(tmp_path / "bad.tar.gz")
    if attack == "cut_short":
        with open(good, "rb") as a, open(bad, "wb") as b:
            b.write(a.read()[:-200])
    elif attack == "garbage":
        with open(bad, "wb") as b:
            b.write(b"not a backup")
    else:
        name, kind = {"traversal": ("../evil", tarfile.REGTYPE), "absolute": ("/tmp/evil", tarfile.REGTYPE),
                      "symlink": ("state.db", tarfile.SYMTYPE), "missing_manifest": ("state.db", tarfile.REGTYPE)}[attack]
        _tar(bad, name, kind=kind)
    before = sorted(os.listdir(tmp_path))
    with pytest.raises(backup.BackupError):
        backup.restore(bad, sp, ap)
    assert sorted(os.listdir(tmp_path)) == before
    assert SQLiteStore(sp).hget("ns", "k") == {"v": 1}


def test_emergency_stop_survives_restart_and_reaches_other_processes(tmp_path):
    store = SQLiteStore(str(tmp_path / "s.db"))
    a, b = Enforcer("nftables", store=store, cache_ttl=0), Enforcer("nftables", store=store, cache_ttl=0)
    a.add(Rule("BLOCK", src_ip="192.0.2.1", ttl_seconds=None))
    a.emergency_disable()
    assert a.check("192.0.2.1", "x", 1) is None
    b.reconcile()
    fresh = Enforcer("nftables", store=SQLiteStore(str(tmp_path / "s.db")))
    fresh.reconcile()
    assert b.suspended and fresh.suspended and fresh.check("192.0.2.1", "x", 1) is None
    assert len(fresh.list()) == 1               # the rule is kept, just not applied
    fresh.resume()
    b.reconcile()
    assert not b.suspended and b.check("192.0.2.1", "x", 1).action == "BLOCK"


def test_operations_api(api):
    api.no_limits()
    root = api.tok["root"]
    made = api.post("/api/v1/system/backups", headers=root).json()
    assert made["verified"]
    assert api.get(f"/api/v1/system/backups/{made['name']}", headers=root).content[:2] == b"\x1f\x8b"
    for bad in ("..%2f..%2fs.db", "s.db", "audit.jsonl"):
        assert api.get(f"/api/v1/system/backups/{bad}", headers=root).status_code == 404
    cfg = api.get("/api/v1/system/config", headers=root)
    assert cfg.json()["secrets"]["NGFW_AUDIT_KEY"] is True
    assert "k" * 40 not in cfg.text and "Correct-Horse" not in cfg.text
    assert api.get("/api/v1/system/status", headers=root).json()["host"]["process_memory_bytes"] > 1e6
    assert api.get("/api/v1/system/interfaces", headers=root).json()
    assert isinstance(api.get("/api/v1/system/logs", headers=root).json(), list)
    m = api.get("/api/v1/model/status", headers=root).json()
    from ngfw.models.integrity import verify_model
    shipped = verify_model(api.server.MODEL_DIR)
    assert m["version"] == shipped["model_version"] and m["verified_files"] == len(shipped["files"]) >= 11
    assert m["drift"]["configured"]
    assert api.post("/api/v1/firewall/emergency-stop", headers=root).json()["suspended"]
    assert api.post("/api/v1/firewall/resume", json={"confirm": "yes"}, headers=root).status_code == 422
    assert not api.post("/api/v1/firewall/resume", json={"confirm": "RESUME"}, headers=root).json()["suspended"]


def test_metrics_report_real_health(api):
    h = api.tok["viewer"]

    def value(name):
        line = next(x for x in api.get("/metrics", headers=h).text.splitlines() if x.startswith(name + " "))
        return float(line.split()[1])
    assert value("cs_enforcement_healthy") == 1 and value("cs_enforcement_live") == 0
    n = api.server.ngfw()
    n.housekeeping = lambda: None           # stop the background loop from repairing the fault
    n._housekeeping = lambda: {}
    n.fw.kernel_error = "simulated"
    assert value("cs_enforcement_healthy") == 0 and value("cs_ready") == 0


def test_every_prometheus_alert_uses_a_metric_that_exists(api):
    import re

    import yaml
    root = os.path.join(os.path.dirname(__file__), "..", "..")
    with open(os.path.join(root, "deploy", "prometheus-alerts.yml")) as f:
        rules = [r for g in yaml.safe_load(f)["groups"] for r in g["rules"]]
    exported = api.get("/metrics", headers=api.tok["viewer"]).text
    for r in rules:
        for name in re.findall(r"\b(?:cs|ngfw)_[a-z_]+", r["expr"]):
            assert f"# TYPE {re.sub('_bucket$', '', name)} " in exported, (r["alert"], name)


def test_alert_investigation_is_recorded_and_filterable(api):
    api.no_limits()
    h = api.tok["analyst"]
    api.post("/api/v1/flows", json=scan(), headers=api.tok["collector"])
    a = api.get("/api/v1/alerts?label=PORTSCAN", headers=h).json()[0]
    assert a["status"] == "new" and a["recommended_response"]
    url = f"/api/v1/alerts/{a['flow_id']}"
    assert api.put(url, json={"status": "nonsense"}, headers=h).status_code == 422
    assert api.put(url, json={"status": "resolved", "note": "authorised scan"}, headers=h).status_code == 200
    done = api.get("/api/v1/alerts?status=resolved", headers=h).json()
    assert [(x["flow_id"], x["history"][0]["by"]) for x in done] == [(a["flow_id"], "analyst")]
    assert api.get("/api/v1/alerts?q=no-such-text", headers=h).json() == []
