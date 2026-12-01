"""What sensors report about traffic that has not finished, and what the rules do with it."""
import itertools
from collections import Counter

import pytest

from ngfw.dataplane.flowtracker import FlowTracker
from ngfw.dataplane.packet import Packet
from ngfw.firewall.protections import ProtectionConfig, ProtectionEngine

A, B = "10.0.0.1", "10.0.0.2"


def pkt(t, flags, sport=40000, src=A, dst=B, dport=80, payload=0):
    f = {"syn": False, "ack": False, "rst": False, "fin": False, "psh": False, **dict.fromkeys(flags, True)}
    return Packet(t, src, dst, sport, dport, "tcp", 40 + payload, payload=payload, **f)


def observed(tracker, t=100.0, icmp=None, kind=None):
    out = tracker.observations(t, icmp or Counter(), 5.0)
    return [o for o in out if kind is None or o["kind"] == kind]


def test_only_impossible_flag_combinations_are_odd():
    names = ("syn", "ack", "rst", "fin", "psh")
    for bits in itertools.product((0, 1), repeat=5):
        flags = [n for n, b in zip(names, bits) if b]
        t = FlowTracker()
        for i in range(12):
            t.observe(pkt(1.0, flags, sport=1000 + i))
        normal = ("ack" in flags or "rst" in flags or "syn" in flags) and not ("syn" in flags and {"fin", "rst"} & set(flags))
        assert bool(observed(t, kind="odd_flags")) != normal, flags


def test_fin_null_and_xmas_scans_alert_but_never_block_and_counts_reset():
    for flags in (["fin"], [], ["fin", "psh"]):
        t = FlowTracker()
        for port in range(50):
            t.observe(pkt(1.0, flags, dport=port + 1))
        (o,) = observed(t, kind="odd_flags")
        assert (o["src_ip"], o["count"]) == (A, 50) and not observed(t, kind="odd_flags")
        v = ProtectionEngine(ProtectionConfig()).observed("odd_flags", o["count"], o["seconds"])
        assert (v.detector, v.action) == ("stealth_scan", "MONITOR")


def test_odd_sources_cannot_use_unlimited_memory():
    t = FlowTracker(max_flows=100)
    for i in range(10_500):
        t.observe(pkt(1.0, ["fin"], src=f"10.{i >> 16}.{i >> 8 & 255}.{i & 255}"))
    assert len(t.odd) == 10_000


def connect(t, n, reply, start=0.0):
    for i in range(n):
        port = 20000 + i
        t.observe(pkt(start, ["syn"], port))
        t.observe(pkt(start, ["syn", "ack"], 80, B, A, port))
        t.observe(pkt(start, ["ack"], port))
        t.observe(pkt(start, ["ack", "psh"], port, payload=30))
        if reply:
            t.observe(pkt(start, ["ack", "psh"], 80, B, A, port, payload=200))


@pytest.mark.parametrize("count,reply,age,alert", [(60, False, 12, True), (60, True, 12, False), (60, False, 5, False),
                                                   (39, False, 12, False)])
def test_slowloris_needs_many_old_connections_with_no_reply(count, reply, age, alert):
    t = FlowTracker(idle_timeout_s=60)
    connect(t, count, reply)
    seen = observed(t, float(age), kind="stalled")
    e = ProtectionEngine(ProtectionConfig())
    assert bool([o for o in seen if e.observed("stalled", o["count"], o["seconds"])]) == alert


@pytest.mark.parametrize("packets,seconds,limited", [(1000, 5, True), (999, 5, False), (3000, 30, False)])
def test_icmp_limit_is_a_rate(packets, seconds, limited):
    v = ProtectionEngine(ProtectionConfig()).observed("icmp", packets, seconds)
    assert (v is not None and v.action == "RATE_LIMIT") == limited


# ------------------------------------------------------------------ through the API
def report(api, obs, sensor="gw", stats=None, who="collector"):
    return api.post("/api/v1/sensor/report", headers=api.tok[who], json={
        "sensor": sensor, "kind": "inline", "stats": stats or {"packets": 1}, "observations": obs})


OBS = {"kind": "icmp", "src_ip": "198.51.100.7", "count": 5000, "seconds": 5}


def flood_rules(api, ip="198.51.100.7"):
    return [r for r in api.get("/api/v1/rules", headers=api.tok["root"]).json() if r["src_ip"] == ip]


def test_observations_follow_the_mode_and_are_not_repeated(api):
    n = api.server.state["ngfw"]
    n.safety.mode = "shadow"
    assert report(api, [OBS]).status_code == 200 and not flood_rules(api)
    n.safety.mode = "assisted"
    n._observed_at.clear()
    before = n.stats["threats"]
    for _ in range(3):
        report(api, [OBS])
    assert [r["action"] for r in flood_rules(api)] == ["RATE_LIMIT"] and n.stats["threats"] == before + 1


def test_trusted_devices_and_management_are_never_touched(api, monkeypatch):
    n = api.server.state["ngfw"]
    n.safety.mode = "autonomous"
    monkeypatch.setattr(n.fw, "is_mgmt", lambda ip: ip == "198.51.100.8")
    n.hosts.trust("198.51.100.7")
    report(api, [OBS, {**OBS, "src_ip": "198.51.100.8"}])
    assert not flood_rules(api) and not flood_rules(api, "198.51.100.8")


@pytest.mark.parametrize("change", [{"kind": "other"}, {"src_ip": "x; nft flush"}, {"count": -1}, {"seconds": 0},
                                    {"dst_port": 70000}, {"dst_ip": "nope"}])
def test_bad_observations_are_refused(api, change):
    assert report(api, [{**OBS, **change}]).status_code == 422 and not flood_rules(api)


def test_only_collectors_can_report_and_there_is_a_limit(api):
    assert report(api, [OBS], who="viewer").status_code == 403
    assert report(api, [OBS] * 201).status_code == 422


def test_overload_is_alerted_and_partial_flows_are_never_judged(api):
    report(api, [], "gw2", {"packets": 1, "uninspected_overload": 0})
    report(api, [], "gw2", {"packets": 1, "uninspected_overload": 500})
    events = api.get("/api/v1/audit?q=SENSOR_OVERLOADED&limit=5", headers=api.tok["root"]).json()
    assert events and "500" in events[0]["rationale"]
    scan = [{"src_ip": "198.51.100.50", "dst_ip": "10.20.0.1", "dst_port": 2000 + i, "outcome": "refused", "partial": True,
             "features": {"proto_tcp": 1, "fwd_pkts": 1, "bwd_pkts": 1, "syn_cnt": 1}} for i in range(40)]
    got = api.post("/api/v1/flows", json=scan, headers=api.tok["collector"]).json()
    assert {e["label"] for e in got} == {"UNINSPECTED"} and not flood_rules(api, "198.51.100.50")
    got = api.post("/api/v1/flows", json=[{**f, "partial": False} for f in scan], headers=api.tok["collector"]).json()
    assert any(e["label"] == "PORTSCAN" for e in got)       # the same flows do alert when they are complete
