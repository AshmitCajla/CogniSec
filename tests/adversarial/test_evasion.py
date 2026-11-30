"""Ways an attacker might try to avoid the rules, or turn them against someone else.

Tests named ``known_limit`` record evasions that still work, so nobody can claim otherwise. If one
starts failing because a detector improved, update the documentation as well.
"""
import random

import pytest

from ngfw.dataplane.flowtracker import HANDSHAKE_S, Packet
from ngfw.dataplane.inline import InlineEngine
from ngfw.firewall.enforcer import Enforcer
from ngfw.firewall.protections import ProtectionConfig, ProtectionEngine
from ngfw.soar.safety import Guardrails, SafetyController

BAD, VICTIM, SERVER = "198.51.100.1", "10.0.0.5", "10.0.1.1"
TCP = {"proto_tcp": 1, "fwd_pkts": 1, "syn_cnt": 1, "fwd_bytes": 60}


def engine():
    return InlineEngine(enforcer=Enforcer(), safety=SafetyController("assisted", Guardrails()),
                        protection=ProtectionEngine(ProtectionConfig()))


def blocked(e):
    return {r["src_ip"] for r in e.fw.list()}


def syn(ts, port, src=BAD, dst=SERVER, sport=None):
    return Packet(ts, src, dst, sport or 20000 + port % 40000, port, "tcp", 60, syn=True, payload=0)


# ------------------------------------------------------------------ still detected
@pytest.mark.parametrize("seed", range(5))
def test_random_order_random_timing_scans_are_detected(seed):
    rng, t = random.Random(seed), 1000.0
    e, hits = ProtectionEngine(ProtectionConfig()), []
    for port in rng.sample(range(1, 60000), 60):
        t += rng.expovariate(1 / rng.choice([0.05, 3, 120]))
        hits.append(e.check(BAD, SERVER, port, TCP, ts=t, outcome=rng.choice(["refused", "unanswered", "half_open"])))
    assert any(v and v.label == "PORTSCAN" for v in hits)


def test_mixing_in_repeated_visits_to_one_open_port_does_not_hide_a_scan():
    """Only *new* targets count, so a decoy connection cannot be reused to earn trust."""
    e, hits = ProtectionEngine(ProtectionConfig()), []
    for i in range(60):
        hits.append(e.check(BAD, SERVER, 443, TCP, ts=1000 + i * 60, outcome="established"))
        hits.append(e.check(BAD, SERVER, 1000 + i, TCP, ts=1030 + i * 60, outcome="refused"))
    assert any(v and v.detector == "slow_scan" for v in hits)


def test_good_behaviour_cannot_be_saved_up():
    e = ProtectionEngine(ProtectionConfig())
    for i in range(500):
        e.check(BAD, f"10.2.{i // 250}.{i % 250}", 443, TCP, ts=1000 + i, outcome="established")
    hits = [e.check(BAD, SERVER, 1000 + i, TCP, ts=5000 + i * 60, outcome="refused") for i in range(20)]
    assert any(v and v.detector == "slow_scan" for v in hits)


def test_an_ack_with_no_data_does_not_fake_an_established_connection():
    e = engine()
    for p in range(1, 40):
        e.on_packet(syn(1000 + p / 100, p))
        e.on_packet(Packet(1000 + p / 100 + .001, BAD, SERVER, 20000 + p, p, "tcp", 52, ack=True, payload=0))
    e.housekeeping(1001 + HANDSHAKE_S)
    assert all(not f.established for f in e.tracker._flows.values())
    assert BAD in blocked(e)


# ------------------------------------------------------------------ cannot be turned on others
def test_a_servers_replies_never_get_the_server_blocked():
    e = engine()
    for p in range(1, 200):
        e.on_packet(syn(1000 + p / 100, 80, sport=30000 + p))
        e.on_packet(Packet(1000 + p / 100, SERVER, BAD, 80, 30000 + p, "tcp", 60, syn=True, ack=True, payload=0))
        e.on_packet(Packet(1000 + p / 100, SERVER, BAD, 80, 30000 + p, "tcp", 40, rst=True, payload=0))
    e.housekeeping(1010.0)
    assert SERVER not in blocked(e)


def test_reflected_syn_acks_do_not_blame_the_server_that_sent_them():
    """An attacker spoofs our address, so innocent servers send us SYN-ACKs that we never asked for."""
    e = engine()
    for i in range(300):
        e.on_packet(Packet(1000 + i / 100, f"93.184.216.{i % 250 + 1}", VICTIM, 443, 10000 + i, "tcp", 60,
                           syn=True, ack=True, payload=0))
    e.housekeeping(1010.0)
    assert blocked(e) == set()


def test_known_limit_spoofed_sources_can_frame_an_outsider():
    """Anyone who can spoof an address can make it look guilty. Rules cannot prove who sent a packet.
    Use anti-spoofing (BCP 38 / uRPF), trusted devices, protected networks and management networks."""
    e = engine()
    for p in range(1, 40):
        e.on_packet(syn(1000 + p / 100, p, src="203.0.113.200"))
    assert blocked(e) == {"203.0.113.200"}


def test_framing_cannot_block_protected_trusted_or_management_addresses():
    e = InlineEngine(enforcer=Enforcer(mgmt_cidrs=["10.9.0.0/24"]), trusted=lambda ip: ip == "10.8.0.8",
                     safety=SafetyController("autonomous", Guardrails(protected_cidrs=["10.7.0.0/24"])))
    for src in ("10.9.0.1", "10.8.0.8", "10.7.0.7"):
        for p in range(1, 60):
            assert e.on_packet(syn(1000 + p / 100, p, src=src)) == "ACCEPT"
    e.housekeeping(1010.0)
    assert blocked(e) == set()


def test_a_spoofed_flood_cannot_create_unlimited_blocks_or_use_unlimited_memory(monkeypatch):
    monkeypatch.setattr("ngfw.dataplane.flowtracker.MAX_HANDSHAKES", 2000)
    e = engine()
    e.tracker.max_flows, e.protect.cfg.max_sources = 2000, 500
    for s in range(300):
        for p in range(1, 20):
            e.on_packet(syn(1000 + s / 100, p, src=f"172.16.{s // 250}.{s % 250 + 1}"))
    e.housekeeping(1010.0)
    assert len(blocked(e)) == 60            # the limit of 60 automatic blocks a minute
    assert e.tracker.active <= 2000 and e.protect.tracked_sources <= 500


# ------------------------------------------------------------------ known limits
def test_known_limit_a_scan_split_over_many_sources_is_not_detected():
    e = ProtectionEngine(ProtectionConfig())
    for i in range(500):
        assert e.check(f"198.51.{i // 10}.1", SERVER, i + 1, TCP, ts=1000 + i, outcome="refused") is None


def test_known_limit_a_flood_inside_one_connection_is_not_detected_by_the_rules():
    e = engine()
    for i in range(5000):
        e.on_packet(Packet(1000 + i / 5000, BAD, SERVER, 5000, 9999, "udp", 1400))
    e.housekeeping(1002.0)
    assert blocked(e) == set()


def test_known_limit_slow_password_guessing_is_below_the_login_rule():
    e = ProtectionEngine(ProtectionConfig())
    f = {"proto_tcp": 1, "fwd_pkts": 12, "bwd_pkts": 12, "fwd_bytes": 1500, "bwd_bytes": 1500}
    assert not any(e.check(BAD, SERVER, 22, f, ts=1000 + i * 5, outcome="established") for i in range(500))


def test_known_limit_encrypted_dns_hides_tunnels():
    """DNS over HTTPS or TLS is not analysed, so only plain DNS on port 53 can raise this alert."""
    e = ProtectionEngine(ProtectionConfig())
    f = {"proto_tcp": 1, "fwd_pkts": 9, "bwd_pkts": 9}
    for i in range(300):
        assert e.check(VICTIM, "9.9.9.9", 443, f, ts=1000 + i, outcome="established",
                       dns_query=f"{random.Random(i).getrandbits(160):040x}.t.example.com") is None
