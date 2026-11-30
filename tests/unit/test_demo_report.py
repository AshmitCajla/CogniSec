"""Unit tests for the demo metrics + report (pure functions, no Docker)."""
from scripts.demo import ATTACKER_IP, VICTIM_IP, compute_metrics, render_report


def _samples():
    # before attack: 2 benign-ish snapshots, then the attacker gets blocked
    return [
        {"ts": 100.0, "flows": 10, "threats": 0, "blocked": 0, "rate_limited": 0, "monitored": 0,
         "active_rules": 0, "protection_blocks": 0, "by_detector": {"PORTSCAN": 0, "BRUTEFORCE": 0},
         "latency_ms_p50": 0.2, "latency_ms_p99": 0.9, "rules_for_attacker": 0, "attacker_rule": None},
        {"ts": 103.0, "flows": 60, "threats": 8, "blocked": 1, "rate_limited": 0, "monitored": 2,
         "active_rules": 1, "protection_blocks": 1, "by_detector": {"PORTSCAN": 1, "BRUTEFORCE": 0},
         "latency_ms_p50": 0.3, "latency_ms_p99": 1.1, "rules_for_attacker": 1,
         "attacker_rule": {"action": "BLOCK", "source": "protection", "reason": "port scan: 24 ports"}},
    ]


def _marks():
    return {"api": "http://localhost:8000", "baseline_reachable": True,
            "attack_start": 101.0, "attack_end": 102.5}


def _events():
    return [{"src_ip": ATTACKER_IP, "label": "PORTSCAN", "action": "BLOCK"},
            {"src_ip": ATTACKER_IP, "label": "PORTSCAN", "action": "BLOCK"},
            {"src_ip": ATTACKER_IP, "label": "BRUTEFORCE", "action": "BLOCK"},
            {"src_ip": "10.10.2.99", "label": "BENIGN", "action": "ALLOW"}]


def _verify():
    return {"attacker_cut_off": True, "nft_rule_present": True, "benign_blocked": False,
            "checks": [{"name": "Attacker blocked", "pass": True},
                       {"name": "nft rule present", "pass": True}]}


def test_compute_metrics_core():
    m = compute_metrics(_samples(), _marks(), _events(), _verify())
    assert m["topology"]["attacker"] == ATTACKER_IP and m["topology"]["victim"] == VICTIM_IP
    assert m["timeline"]["baseline_reachable"] is True
    # attacker blocked at ts=103, attack started at 101 -> 2.0s
    assert m["timeline"]["time_to_attacker_blocked_s"] == 2.0
    assert m["detection"]["attacker_flow_labels"] == {"PORTSCAN": 2, "BRUTEFORCE": 1}
    assert m["detection"]["protection_detector_trips"].get("PORTSCAN") == 1
    assert m["enforcement"]["attacker_blocked"] is True and m["enforcement"]["nft_rule_present"] is True
    assert m["enforcement"]["rules_created_during_attack"] == 1
    assert m["system"]["flows_processed"] == 50
    assert m["system"]["throughput_flows_per_s"] is not None


def test_render_report_contains_key_sections():
    m = compute_metrics(_samples(), _marks(), _events(), _verify())
    r = render_report(m)
    for section in ("Live Attack Demo Report", "Topology", "What the firewall detected",
                    "System metrics", "Verification checklist", "Reproduce"):
        assert section in r
    assert "PORTSCAN" in r and "2.0 s" in r
    assert r.count("✅") >= 2  # the passing checks render


def test_metrics_handle_no_block():
    # attacker never blocked -> times are None, no crash
    s = _samples()[:1]
    m = compute_metrics(s, _marks(), [], {"checks": [], "attacker_cut_off": False, "nft_rule_present": False})
    assert m["timeline"]["time_to_attacker_blocked_s"] is None
    assert m["enforcement"]["attacker_blocked"] is False
    render_report(m)  # must not raise
