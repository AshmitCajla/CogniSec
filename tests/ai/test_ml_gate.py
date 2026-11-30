"""AI verdicts must not act alone unless the model was validated on this network."""
import pytest

from ngfw.dataplane.flowtracker import FlowTracker, Packet
from ngfw.soar.safety import SafetyController


@pytest.mark.parametrize("mode", ["assisted", "autonomous"])
def test_unvalidated_model_only_recommends(mode):
    sc = SafetyController(mode, ml_trusted=False)
    ev = {"src_ip": "198.51.100.1", "dst_ip": "10.10.1.1", "label": "DOS"}
    for action in ("block_source", "rate_limit_source", "block_external_peer", "isolate_internal_host",
                   "force_mfa_target_users"):
        assert sc.decide(action, {}, ev)[0] == "queue", action
    assert sc.decide("notify", {}, ev)[0] == "execute"
    assert not sc.gate_rule("BLOCK", ["198.51.100.1"], ml=True)[0]
    assert sc.gate_rule("BLOCK", ["198.51.100.1"])[0]          # deterministic rules still act
    assert SafetyController(mode, ml_trusted=True).decide("block_source", {}, ev)[0] == "execute"


def test_repeated_detections_ask_once():
    sc = SafetyController("assisted", ml_trusted=False)
    ev = {"src_ip": "198.51.100.1", "dst_ip": "10.10.1.1"}
    ids = {sc.decide("block_source", {}, ev)[1].id for _ in range(20)}
    assert len(ids) == 1 and len(sc.list_pending()) == 1
    sc.reject(ids.pop(), "x")
    assert sc.decide("block_source", {}, ev)[1].status == "pending"     # a new detection asks again


def test_api_uses_the_safe_default(api):
    n = api.server.ngfw()
    assert n.safety.ml_trusted is False
    assert api.get("/api/v1/summary", headers=api.tok["viewer"]).json()["ml_enforcement"] is False


def tcp(ts, src, dst, sport, dport, **flags):
    return Packet(ts, src, dst, sport, dport, "tcp", 60, **flags)


def test_late_packets_after_close_do_not_create_a_flow():
    t = FlowTracker()
    t.observe(tcp(1.0, "c", "s", 5000, 80, syn=True))
    assert t.observe(tcp(1.1, "c", "s", 5000, 80, rst=True))[1]
    assert t.observe(tcp(1.2, "s", "c", 80, 5000, fin=True, ack=True)) == (False, None)
    assert t.observe(tcp(1.3, "c", "s", 5000, 80, ack=True)) == (False, None)
    assert t.active == 0 and t.prune_idle(500.0) == []
    assert t.observe(tcp(1.4, "c", "s", 5000, 80, syn=True))[0]         # real port reuse still counts


def test_unknown_direction_never_blames_anyone():
    t = FlowTracker(idle_timeout_s=10)
    assert not t.observe(tcp(1.0, "s", "c", 443, 5000, ack=True))[0]    # joined mid-connection, server side
    assert not t.observe(tcp(1.0, "a", "b", 5000, 6000, ack=True))[0]   # cannot tell
    assert t.prune_idle(100.0) == []
    assert t.observe(tcp(200.0, "c", "s", 5001, 443, ack=True))[0]      # an ACK flood at a service still counts
