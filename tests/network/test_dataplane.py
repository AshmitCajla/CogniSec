"""Inline data-plane tests: streaming flow aggregation + per-packet decisions (no OS deps)."""
import random

from ngfw.dataplane.flowtracker import FlowTracker, Packet
from ngfw.dataplane.inline import VERDICT_ACCEPT, VERDICT_DROP, InlineEngine
from ngfw.dataplane.nfqueue import build_queue_rules
from ngfw.firewall.enforcer import Enforcer, Rule
from ngfw.firewall.protections import ProtectionConfig, ProtectionEngine


def _syn(src, dst, sport, dport, ts, length=60):
    return Packet(ts, src, dst, sport, dport, "tcp", length, syn=True)


# -- FlowTracker --------------------------------------------------------------------------
def test_tracker_new_flow_and_direction():
    t = FlowTracker()
    is_new, done = t.observe(_syn("a", "b", 1111, 80, 1.0))
    assert is_new and done is None and t.active == 1
    # reply packet maps to the same flow (reverse 5-tuple), not a new one
    is_new2, _ = t.observe(Packet(1.01, "b", "a", 80, 1111, "tcp", 500, ack=True))
    assert is_new2 is False and t.active == 1


def test_tracker_completes_on_rst_and_double_fin():
    t = FlowTracker()
    t.observe(_syn("a", "b", 2000, 80, 1.0))
    _, done = t.observe(Packet(1.1, "a", "b", 2000, 80, "tcp", 40, rst=True))
    assert done is not None and done["src_ip"] == "a" and "features" in done and t.active == 0

    t.observe(_syn("a", "b", 2001, 80, 2.0))
    _, d1 = t.observe(Packet(2.1, "a", "b", 2001, 80, "tcp", 40, fin=True))
    assert d1 is None
    _, d2 = t.observe(Packet(2.2, "b", "a", 80, 2001, "tcp", 40, fin=True))
    assert d2 is not None and d2["features"]["fin_cnt"] >= 2


def test_tracker_idle_prune_and_bound():
    t = FlowTracker(idle_timeout_s=10, max_flows=50)
    t.observe(_syn("a", "b", 3000, 80, 100.0))
    assert t.prune_idle(now=100.0) == []           # not idle yet
    out = t.prune_idle(now=200.0)
    assert len(out) == 1 and t.active == 0
    for i in range(200):
        t.observe(_syn(f"s{i}", "b", 4000 + i, 80, 300.0))
    assert t.active <= 50


def test_tracker_feature_schema_keys():
    t = FlowTracker()
    t.observe(_syn("a", "b", 5000, 443, 1.0, length=100))
    _, done = t.observe(Packet(1.2, "a", "b", 5000, 443, "tcp", 40, rst=True))
    f = done["features"]
    for k in ("fwd_pkts", "bwd_pkts", "syn_cnt", "proto_tcp", "bytes_per_s", "dst_port_norm"):
        assert k in f


# -- InlineEngine -------------------------------------------------------------------------
def test_inline_blocks_scan_and_then_kernel_rule_short_circuits():
    fw = Enforcer()
    eng = InlineEngine(enforcer=fw, protection=ProtectionEngine(ProtectionConfig(scan_distinct_ports=15)))
    verdicts = [eng.on_packet(_syn("10.0.0.9", "10.0.0.1", 40000 + p, p, 1.0 + p * 0.01)) for p in range(1, 25)]
    assert VERDICT_DROP in verdicts
    assert any(r["source"] == "protection-inline" and r["action"] == "BLOCK" for r in fw.list())
    # once the rule exists, a fresh packet from the scanner is dropped by the rule-check fast path
    assert eng.on_packet(_syn("10.0.0.9", "10.0.0.1", 59999, 8080, 5.0)) == VERDICT_DROP
    assert eng.stats["protection_drops"] >= 1 and eng.stats["rule_drops"] >= 1


def test_inline_accepts_benign():
    eng = InlineEngine(protection=ProtectionEngine(ProtectionConfig()))
    for i in range(30):
        v = eng.on_packet(_syn("10.0.0.20", f"93.184.{i % 3}.1", 50000 + i, 443, 1.0 + i * 2.0))
        assert v == VERDICT_ACCEPT


def test_inline_respects_existing_block_rule():
    fw = Enforcer()
    fw.add(Rule("BLOCK", src_ip="6.6.6.6"))
    eng = InlineEngine(enforcer=fw)
    assert eng.on_packet(_syn("6.6.6.6", "10.0.0.1", 1234, 80, 1.0)) == VERDICT_DROP


def test_inline_rate_limit_is_probabilistic():
    fw = Enforcer()
    fw.add(Rule("RATE_LIMIT", src_ip="7.7.7.7"))
    drop_all = InlineEngine(enforcer=fw, rate_limit_drop_prob=1.0, rng=random.Random(0))
    assert drop_all.on_packet(_syn("7.7.7.7", "10.0.0.1", 1, 80, 1.0)) == VERDICT_DROP
    fw2 = Enforcer()
    fw2.add(Rule("RATE_LIMIT", src_ip="7.7.7.7"))
    keep_all = InlineEngine(enforcer=fw2, rate_limit_drop_prob=0.0, rng=random.Random(0))
    assert keep_all.on_packet(_syn("7.7.7.7", "10.0.0.1", 1, 80, 1.0)) == VERDICT_ACCEPT


def test_inline_emits_completed_flows():
    seen = []
    eng = InlineEngine(on_flow=seen.append)
    eng.on_packet(_syn("a", "b", 9000, 80, 1.0))
    eng.on_packet(Packet(1.1, "a", "b", 9000, 80, "tcp", 40, rst=True))
    assert len(seen) == 1 and seen[0]["src_ip"] == "a"


# -- nft rule construction ----------------------------------------------------------------
def test_build_queue_rules():
    fwd = build_queue_rules("forward", 0)
    assert any("hook forward priority 0" in c for c in fwd)
    assert any("queue num 0 bypass" in c for c in fwd)
    host = build_queue_rules("host", 3)
    assert any("hook input priority 0" in c for c in host)
    assert any("queue num 3 bypass" in c for c in host)


def test_inspection_is_limited_so_overload_cannot_drop_traffic():
    import pytest

    from ngfw.dataplane.nfqueue import QUEUE_LENGTH
    for pps in (100, 8000, 1_000_000):
        queue, overload = build_queue_rules("forward", 0, pps)[-2:]
        assert f"limit rate {pps}/second" in queue and "counter comment cs-overload" in overload
        assert int(queue.split("burst ")[1].split()[0]) < QUEUE_LENGTH      # a burst can never fill the queue
    for bad in (0, 99, 1_000_001):
        with pytest.raises(ValueError):
            build_queue_rules("forward", 0, bad)
