"""The presenter view's story must follow the records exactly: who detected it, who approved it, and
whether the AI acted alone."""
import ipaddress
import time
from types import SimpleNamespace

from ngfw.api import theatre
from ngfw.firewall.enforcer import Rule


def fake(events, rules=(), approvals=(), live=True, counters=None, trusted=True):
    rules = {r.rule_id: r for r in rules}
    fw = SimpleNamespace(rules=rules, live=live, _refresh=lambda: None, status=lambda: {"live": live, "suspended": False},
                         enforcement=lambda rid: "enforced" if live else "simulated",
                         backend=SimpleNamespace(counters=lambda: counters or {}))
    safety = SimpleNamespace(all_approvals=lambda: list(approvals), mode="assisted", ml_trusted=trusted,
                             ml_scope=[ipaddress.ip_network("10.66.2.0/24")])
    return SimpleNamespace(events=events, fw=fw, safety=safety, hosts=SimpleNamespace(records=lambda: []))


def stages(inc):
    return {s["name"]: s for s in inc["stages"]}


def test_ai_block_without_approval_is_marked_ai_alone_with_the_kernel_counter():
    now = time.time()
    ev = {"type": "flow", "ts": now - 5, "src_ip": "10.66.1.66", "dst_ip": "10.66.2.10", "label": "WEB_ATTACK",
          "threat_score": 0.97, "severity": "high", "rationale": "payload looks like SQL injection",
          "enforcement": "enforced", "rule_id": "r-0000000a"}
    rule = Rule("BLOCK", src_ip="10.66.1.66", source="soar:PB-05", rule_id="r-0000000a")
    out = theatre.build(fake([ev], [rule], counters={"r-0000000a": 4321}), True)
    inc = out["incidents"][0]
    st = stages(inc)
    assert inc["ai_alone"] and inc["attacker"] == "10.66.1.66"
    assert st["Detected"]["detector"] == "ai" and st["Approved"]["state"] == "skipped"
    assert st["Kernel rule enforced"] == {**st["Kernel rule enforced"], "state": "done", "rule_id": "r-0000000a", "packets": 4321}
    assert out["kernel"] == {"available": True, "error": None, "packets_total": 4321}
    assert out["mode"]["ai_scope"] == ["10.66.2.0/24"] and inc["explanation"] == "Payload looks like SQL injection"


def test_a_rule_detection_approved_by_a_person_is_not_ai_alone():
    now = time.time()
    evs = [{"type": "flow", "ts": now - 9, "src_ip": "10.66.1.66", "dst_ip": "10.66.2.10", "label": "PORTSCAN", "threat_score": 1.0},
           {"type": "flow", "ts": now - 8, "src_ip": "10.66.1.66", "dst_ip": "10.66.2.10", "label": "PORTSCAN", "detector": "port_scan",
            "threat_score": 1.0, "confidence": 1.0, "rationale": "deterministic protection — port scan: 25 ports",
            "enforcement": "awaiting_approval"},
           {"type": "admin", "ts": now - 4, "action": "APPROVAL_APPROVE", "approval_id": "appr-1", "by": "ann"}]
    appr = {"id": "appr-1", "status": "executed", "approver": "ann", "proposed_at": now - 8,
            "event": {"src_ip": "10.66.1.66"}, "undone_at": now - 1, "undo_status": "removed"}
    rule = Rule("BLOCK", src_ip="10.66.1.66", source="soar:PB-02", rule_id="r-0000000b")
    inc = theatre.build(fake(evs, [rule], [appr]), True)["incidents"][0]
    st = stages(inc)
    assert not inc["ai_alone"]
    assert st["Detected"]["detector"] == "rule" and st["Detected"]["by"] == "port_scan"
    assert st["Approved"]["state"] == "done" and st["Approved"]["by"] == "ann" and st["Approved"]["ts"] == now - 4
    assert st["Undone"]["state"] == "done" and st["Recovered"]["state"] == "not_reached"
    assert inc["explanation"] == "Port scan: 25 ports"


def test_simulation_never_reports_a_kernel_rule_and_viewers_do_not_see_approvers():
    now = time.time()
    ev = {"type": "flow", "ts": now - 2, "src_ip": "203.0.113.5", "dst_ip": "10.20.0.1", "label": "PORTSCAN",
          "detector": "port_scan", "threat_score": 1.0}
    appr = {"id": "appr-2", "status": "executed", "approver": "ann", "proposed_at": now - 2, "event": {"src_ip": "203.0.113.5"}}
    rule = Rule("BLOCK", src_ip="203.0.113.5", source="soar:PB-02")
    out = theatre.build(fake([ev], [rule], [appr], live=False), False)
    st = stages(out["incidents"][0])
    assert st["Kernel rule enforced"]["state"] == "simulated" and "packets" not in st["Kernel rule enforced"]
    assert out["kernel"]["available"] is False and "by" not in st["Approved"]


def test_old_events_are_not_an_incident():
    ev = {"type": "flow", "ts": time.time() - 4000, "src_ip": "203.0.113.5", "label": "PORTSCAN"}
    assert theatre.build(fake([ev]), True)["incidents"] == []


def test_an_undone_rule_still_shows_it_was_enforced_and_when_it_was_removed():
    now = time.time()
    evs = [{"type": "flow", "ts": now - 30, "src_ip": "198.51.100.7", "dst_ip": "10.66.2.10", "label": "PORTSCAN",
            "detector": "port_scan", "threat_score": 1.0}]
    appr = {"id": "appr-3", "status": "executed", "approver": "ann", "proposed_at": now - 29,
            "event": {"src_ip": "198.51.100.7"}, "undone_at": now - 5, "undo_status": "undone"}
    hist = [{"id": "r-0000000c", "from": None, "to": "ENFORCED", "ts": now - 20, "action": "BLOCK", "src_ip": "198.51.100.7",
             "source": "soar:PB-02"},
            {"id": "r-0000000c", "from": "ENFORCED", "to": "REMOVED", "ts": now - 4, "action": "BLOCK", "src_ip": "198.51.100.7",
             "source": "soar:PB-02"},
            {"id": "r-0000000d", "from": None, "to": "ENFORCED", "ts": now - 3, "action": "BLOCK", "src_ip": "203.0.113.9",
             "source": "manual:bob"}]
    n = fake(evs, approvals=[appr])
    n.lifecycle = SimpleNamespace(history=lambda limit: list(reversed(hist)))
    inc = theatre.build(n, True)["incidents"][0]
    st = stages(inc)
    k = st["Kernel rule enforced"]
    assert k["state"] == "done" and k["rule_id"] == "r-0000000c" and k["ts"] == now - 20
    assert k["ended"] == "removed" and k["ended_at"] == now - 4
    assert st["Undone"]["state"] == "done" and not inc["ai_alone"]
