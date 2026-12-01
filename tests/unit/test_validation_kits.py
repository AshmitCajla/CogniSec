"""The validation tools must say BLOCKED until real evidence exists, and must not accept easy substitutes."""
import hashlib
import importlib.util
import json
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
spec = importlib.util.spec_from_file_location("evidence", os.path.join(ROOT, "validation", "evidence.py"))
e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e)

NOW = 2_000_000_000.0
PHYSICAL = {"container": False, "virtualisation": "none"}


def soak(days=14.01, ready=lambda i: True, step=60):
    n = int(days * 86400 / step)
    return [{"t": NOW - (n - i) * step, "up": True, "ready": ready(i)} for i in range(n + 1)]


def test_soak_needs_fourteen_real_days():
    assert e.judge_soak(soak(), NOW)[0] == []
    assert any("days" in p for p in e.judge_soak(soak(13.9), NOW)[0])
    assert e.judge_soak([], NOW)[0]
    assert any("future" in p for p in e.judge_soak([{**r, "t": r["t"] + 7200} for r in soak()], NOW)[0])
    rows = soak()
    assert any("gap" in p for p in e.judge_soak(rows[:5000] + rows[5012:], NOW)[0])
    assert any("samples exist" in p for p in e.judge_soak(soak(step=120), NOW)[0])
    assert any("99.5%" in p for p in e.judge_soak(soak(ready=lambda i: i % 150 != 0), NOW)[0])
    assert any("backwards" in p for p in e.judge_soak(rows[:10] + rows[5:], NOW)[0])


def test_an_edited_soak_log_fails(tmp_path, capsys):
    path = str(tmp_path / "log")
    for i in range(4):
        e.append(path, {"t": NOW + i, "up": True, "ready": i != 2})
    assert len(e.read_chain(path)) == 4
    assert e.main(["soak-check", "--log", path]) == 3               # intact, but not enough: BLOCKED
    with open(path) as f:
        text = f.read()
    with open(path, "w") as f:
        f.write(text.replace('"ready": false', '"ready": true'))
    assert e.main(["soak-check", "--log", path]) == 1 and "FAILED" in capsys.readouterr().out
    assert e.main(["soak-check", "--log", str(tmp_path / "none")]) == 3


def iperf(mbps=900, loss=0.01, seconds=300, udp=True):
    s = {"seconds": seconds, "bits_per_second": mbps * 1e6}
    return {"end": {"sum": {**s, "lost_percent": loss}} if udp else {"sum_received": s}}


def test_throughput_needs_physical_hardware_and_measured_loss():
    good = {"without_cognisecure": iperf(), "with_cognisecure": iperf()}
    assert e.judge_throughput(good, PHYSICAL, 800, 0.1)[0] == []
    for env in ({"container": True, "virtualisation": "none"}, {"container": False, "virtualisation": "kvm"},
                {"container": False, "virtualisation": "unknown"}):
        assert e.judge_throughput(good, env, 800, 0.1)[0]
    for bad in (iperf(mbps=700), iperf(loss=1), iperf(seconds=10), iperf(udp=False), {}):
        assert e.judge_throughput({**good, "with_cognisecure": bad}, PHYSICAL, 800, 0.1)[0], bad
    assert e.judge_throughput({"with_cognisecure": iperf()}, PHYSICAL, 800, 0.1)[0]


SNAP = {"t": 1.0, "machine": "a", "boot_id": "1", "container": False, "permanent_rules": ["r1"], "users_hash": "u",
        "users": 1, "audit": {"valid": True, "complete": True, "keyed": True, "records_checked": 5}, "kernel_table": True}


def test_reboot_and_recovery_need_a_real_restart_or_another_computer():
    rebooted, other = {**SNAP, "t": 2.0, "boot_id": "2"}, {**SNAP, "t": 2.0, "machine": "b", "boot_id": "9"}
    assert e.judge_reboot(SNAP, rebooted) == [] and e.judge_recovery(SNAP, other) == []
    assert e.judge_reboot(SNAP, {**SNAP, "t": 2.0}) and e.judge_reboot(SNAP, other)
    assert e.judge_recovery(SNAP, rebooted)
    for change in ({"permanent_rules": []}, {"users_hash": "x"}, {"container": True}, {"machine": None}, {"t": 0.5},
                   {"audit": {**SNAP["audit"], "valid": False}}, {"audit": {**SNAP["audit"], "complete": False}},
                   {"audit": {**SNAP["audit"], "records_checked": 4}}):
        assert e.judge_reboot(SNAP, {**rebooted, **change}) and e.judge_recovery(SNAP, {**other, **change}), change
    assert e.judge_reboot(SNAP, {**rebooted, "kernel_table": None})
    assert e.judge_recovery({**SNAP, "permanent_rules": []}, {**other, "permanent_rules": []})


def test_a_snapshot_reads_real_data_and_never_overwrites(tmp_path, monkeypatch):
    from ngfw.audit import AuditLog
    from ngfw.security.auth import Identity
    from ngfw.state.store import SQLiteStore
    from tests.conftest import PW
    monkeypatch.setenv("NGFW_STATE_PATH", str(tmp_path / "s.db"))
    monkeypatch.setenv("NGFW_AUDIT", str(tmp_path / "a.jsonl"))
    monkeypatch.setenv("NGFW_AUDIT_KEY", "k" * 40)
    Identity(SQLiteStore(str(tmp_path / "s.db"))).create_user("root", PW, "admin")
    AuditLog(str(tmp_path / "a.jsonl")).append({"type": "x"})
    out = str(tmp_path / "snap.json")
    assert e.main(["snapshot", "--out", out]) == 0
    with open(out) as f:
        text = f.read()
    assert json.loads(text)["users"] == 1 and json.loads(text)["audit"]["valid"] and "root" not in text
    with pytest.raises(FileExistsError):
        e.main(["snapshot", "--out", out])
    assert e.main(["compare", "recovery", out, out]) == 3


def alerts(n=300, wrong=0, flows=10_000_000, days=14, **row):
    r = {"verdict": "attack", "reviewer": "a", "why": "b", **row}
    return {"alerts_in_log": n, "flows_analysed": flows, "days": days,
            "alerts": [{**r, "verdict": "false_alarm"} if i < wrong else dict(r) for i in range(min(n, 300))]}


def test_false_alarm_review_needs_people_and_enough_traffic():
    assert e.judge_alerts(alerts())[0] == []
    for bad in (alerts(reviewer=""), alerts(why=""), alerts(verdict="unsure"), alerts(days=13), alerts(flows=1000),
                alerts(n=1_000_000, wrong=150), {**alerts(), "alerts": []}, {**alerts(), "flows_analysed": None}):
        assert e.judge_alerts(bad)[0]


def test_empty_templates_and_made_up_records_are_blocked(tmp_path):
    for kind in ("pentest", "licence"):
        path = os.path.join(ROOT, "validation", f"{kind}-template.json")
        assert e.main(["decision", kind, path]) == 3
        with open(path) as f:
            assert set(e.REQUIRED[kind]) < set(json.load(f))
    report = b"the report"
    good = {**dict.fromkeys(e.REQUIRED["pentest"], "x"), "independent_of_the_project": True, "critical_open": 0,
            "high_open": 0, "report_sha256": hashlib.sha256(report).hexdigest()}
    assert e.judge_decision("pentest", good, report) == []
    for change, rep in (({"independent_of_the_project": False}, report), ({"high_open": 1}, report), ({}, None),
                        ({}, b"another"), ({"signed_off_by": ""}, report)):
        assert e.judge_decision("pentest", {**good, **change}, rep)
    lic = {**dict.fromkeys(e.REQUIRED["licence"], True)}
    assert e.judge_decision("licence", lic, None) == []
    assert e.judge_decision("licence", {**lic, "scapy_test_use_reviewed": False}, None)


def test_oidc_check_refuses_fake_providers(monkeypatch, capsys):
    import io
    for url in ("", "http://idp.example/keys", "https://localhost/keys", "https://127.0.0.1/keys"):
        monkeypatch.setenv("OIDC_JWKS_URL", url)
        monkeypatch.setattr("sys.stdin", io.StringIO("a.b.c"))
        assert e.main(["oidc"]) == 3
    assert "REQUIREMENT MET" not in capsys.readouterr().out
