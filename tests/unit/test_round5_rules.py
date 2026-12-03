"""Round 5 rules: a flood inside kept-alive connections, ACK scans, and DNS tunnels that keep one port."""
from collections import Counter

import pytest

from ngfw.dataplane.flowtracker import MAX_QUERIES, FlowTracker
from ngfw.dataplane.packet import Packet
from ngfw.firewall.protections import ProtectionConfig, ProtectionEngine

A, B, C = "10.0.0.1", "10.0.0.2", "10.0.0.3"


def tcp(t, src, dst, sport, dport, flags=(), payload=0):
    f = {"syn": False, "ack": False, "rst": False, "fin": False, "psh": False, **dict.fromkeys(flags, True)}
    return Packet(t, src, dst, sport, dport, "tcp", 40 + payload, payload=payload, **f)


def udp(t, src, dst, sport, dport, name=None, payload=40):
    return Packet(t, src, dst, sport, dport, "udp", 28 + payload, payload=payload, dns_query=name)


def run(tracker, packets):
    done = [d for p in packets if (d := tracker.observe(p)[1])]
    return done + tracker.prune_idle(1e9)


def keepalive(t0, requests, gap, sport=40000, src=A, dst=B, close=True):
    """One kept-alive HTTP connection with ``requests`` request and response pairs, ``gap`` seconds apart."""
    out = [tcp(t0, src, dst, sport, 80, ["syn"]), tcp(t0, dst, src, 80, sport, ["syn", "ack"]),
           tcp(t0, src, dst, sport, 80, ["ack"])]
    t = t0
    for _ in range(requests):
        t += gap
        out += [tcp(t, src, dst, sport, 80, ["ack", "psh"], 300), tcp(t, dst, src, 80, sport, ["ack", "psh"], 1400),
                tcp(t, dst, src, 80, sport, ["ack", "psh"], 900), tcp(t, src, dst, sport, 80, ["ack"])]
    if close:
        out += [tcp(t, src, dst, sport, 80, ["fin", "ack"]), tcp(t, dst, src, 80, sport, ["fin", "ack"])]
    return out


# ------------------------------------------------------------------ requests on one connection
def test_turns_count_requests_that_follow_a_reply():
    (f,) = run(FlowTracker(), keepalive(1.0, 40, 0.01))
    assert f["turns"] == 39         # the first request follows nothing the server sent


def test_an_upload_or_download_is_one_turn_whatever_its_size():
    pk = [tcp(1, A, B, 40000, 80, ["syn"]), tcp(1, B, A, 80, 40000, ["syn", "ack"]), tcp(1, A, B, 40000, 80, ["ack"])]
    pk += [tcp(1 + i / 1000, A, B, 40000, 80, ["ack"], 1400) for i in range(500)]       # upload
    pk += [tcp(2, B, A, 80, 40000, ["ack", "psh"], 200)]
    pk += [tcp(3, A, B, 40000, 80, ["ack", "psh"], 100)]                              # one more request
    pk += [p for i in range(500) for p in (tcp(3 + i / 1000, B, A, 80, 40000, ["ack"], 1400),
                                            tcp(3 + i / 1000, A, B, 40000, 80, ["ack"]))]  # download, client ACKs only
    pk += [tcp(4, A, B, 40000, 80, ["fin", "ack"]), tcp(4, B, A, 80, 40000, ["fin", "ack"])]
    (f,) = run(FlowTracker(), pk)
    assert f["turns"] == 1


def test_udp_has_no_turns():
    pk = [p for i in range(50) for p in (udp(1 + i / 100, A, B, 5000, 5004), udp(1 + i / 100, B, A, 5004, 5000))]
    (f,) = run(FlowTracker(), pk)
    assert f["turns"] == 0


def flood(engine, conns, turns, secs, src=A, dst=B, port=80, t0=1000.0):
    feats = {"proto_tcp": 1, "fwd_pkts": turns * 2, "bwd_pkts": turns * 2, "syn_cnt": 1, "ack_cnt": turns * 4,
             "duration_ms": secs * 1000, "fwd_bytes": turns * 340, "bwd_bytes": turns * 2400,
             "fwd_data_bytes": turns * 300, "bwd_data_bytes": turns * 2300}
    return [engine.check(src, dst, port, feats, ts=t0 + i * 0.2, outcome="established", turns=turns)
            for i in range(conns)]


@pytest.mark.parametrize("conns,turns,secs,alert", [
    (3, 30, 2.0, True),         # three busy connections
    (12, 96, 11.6, True),       # slow: 8.3 requests a second, as a flood over a 60 ms path
    (2, 99, 2.0, False),        # two are not enough
    (3, 24, 1.0, False),        # too few requests on each
    (3, 143, 56.4, False),      # many requests, slowly: the busiest normal connection in CTU-Normal-20
    (6, 22, 4.5, False),        # the fastest normal connection with 20 or more requests (CTU-Normal-27)
    (1, 300, 10.0, True),       # one connection with very many requests
    (1, 299, 10.0, False),
])
def test_request_flood_needs_several_busy_connections_to_one_service(conns, turns, secs, alert):
    got = [v for v in flood(ProtectionEngine(), conns, turns, secs) if v]
    assert bool(got) == alert
    if alert:
        assert (got[0].detector, got[0].action, got[0].label) == ("request_flood", "MONITOR", "DOS")


def test_request_flood_counts_each_service_separately_and_can_rate_limit():
    e = ProtectionEngine()
    for port in (80, 443, 8080):
        assert not any(flood(e, 2, 50, 1.0, port=port))
    cfg = ProtectionConfig.from_env({"NGFW_PROT_REQUEST_FLOOD_ACTION": "rate_limit"})
    assert [v.action for v in flood(ProtectionEngine(cfg), 3, 50, 1.0) if v] == ["RATE_LIMIT"]
    with pytest.raises(ValueError):
        ProtectionConfig.from_env({"NGFW_PROT_REQUEST_FLOOD_ACTION": "BLOCK"})


@pytest.mark.parametrize("turns", [None, float("nan"), -5, "x"])
def test_missing_or_bad_turns_are_ignored(turns):
    e = ProtectionEngine()
    feats = {"proto_tcp": 1, "fwd_pkts": 9, "bwd_pkts": 9, "syn_cnt": 1, "ack_cnt": 9, "duration_ms": 10,
             "fwd_data_bytes": 900, "bwd_data_bytes": 900}
    assert not any(e.check(A, B, 80, feats, ts=1000 + i, outcome="established", turns=turns) for i in range(20))


def test_keepalive_flood_end_to_end_from_packets():
    e, t = ProtectionEngine(), FlowTracker()
    flows = run(t, [p for i in range(4) for p in keepalive(1.0, 40, 0.02, sport=40000 + i)])
    got = [e.check(f["src_ip"], f["dst_ip"], f["dst_port"], f["features"], ts=f["ts"], outcome=f["outcome"],
                   turns=f["turns"]) for f in flows]
    assert [v.detector for v in got if v] == ["request_flood"]
    # the same requests at a browsing pace (one a second) are not a flood
    e, t = ProtectionEngine(), FlowTracker()
    flows = run(t, [p for i in range(4) for p in keepalive(1.0, 40, 1.0, sport=40000 + i)])
    assert not any(e.check(f["src_ip"], f["dst_ip"], f["dst_port"], f["features"], ts=f["ts"],
                           outcome=f["outcome"], turns=f["turns"]) for f in flows)


# ------------------------------------------------------------------ ACK scans
def observed(t, kind):
    return [o for o in t.observations(100.0, Counter(), 5.0) if o["kind"] == kind]


def ack_scan(t, ports, src=A, dst=B, start=1):
    for port in range(start, start + ports):
        t.observe(tcp(1.0, src, dst, 50000, port, ["ack"]))
        t.observe(tcp(1.0, dst, src, port, 50000, ["rst"]))


def test_ack_probes_answered_by_resets_are_counted_against_their_sender():
    t = FlowTracker()
    ack_scan(t, 300)                    # ports below and above 1024
    ack_scan(t, 5, src=C)
    (o,) = observed(t, "reset_probes")
    assert (o["src_ip"], o["count"]) == (A, 300)
    assert not observed(t, "reset_probes")              # counts start again after each report
    v = ProtectionEngine().observed(o["kind"], o["count"], o["seconds"])
    assert (v.detector, v.action, v.label) == ("ack_scan", "MONITOR", "PORTSCAN")


def test_ack_scan_needs_enough_targets():
    e = ProtectionEngine()
    assert e.observed("reset_probes", 14, 5.0) is None and e.observed("reset_probes", 15, 5.0) is not None


@pytest.mark.parametrize("case", ["handshake", "data_first", "late_packet", "repeated_target", "no_reply",
                                  "reset_after_data"])
def test_normal_resets_are_not_ack_probes(case):
    t = FlowTracker()
    for port in range(1, 40):
        if case == "handshake":         # a refused connection is a failed handshake, counted elsewhere
            t.observe(tcp(1, A, B, 50000, port, ["syn"]))
            t.observe(tcp(1, B, A, port, 50000, ["rst", "ack"]))
        elif case == "data_first":      # joined an open connection that the other side had forgotten
            t.observe(tcp(1, A, B, 50000, port, ["ack", "psh"], 100))
            t.observe(tcp(1, B, A, port, 50000, ["rst"]))
        elif case == "late_packet":     # a last ACK after the connection closed
            for p in keepalive(1, 2, 0.01, sport=40000 + port, src=A, dst=B):
                t.observe(p)
            t.observe(tcp(2, A, B, 40000 + port, 80, ["ack"]))
            t.observe(tcp(2, B, A, 80, 40000 + port, ["rst"]))
        elif case == "repeated_target":
            t.observe(tcp(1, A, B, 50000 + port, 443, ["ack"]))
            t.observe(tcp(1, B, A, 443, 50000 + port, ["rst"]))
        elif case == "no_reply":        # a filtered port: nothing to learn
            t.observe(tcp(1, A, B, 50000, port, ["ack"]))
        else:
            t.observe(tcp(1, A, B, 50000, port, ["ack"]))
            t.observe(tcp(1, B, A, port, 50000, ["ack", "psh"], 50))
            t.observe(tcp(1, B, A, port, 50000, ["rst"]))
    assert not observed(t, "reset_probes")


def test_reset_probe_memory_is_bounded():
    t = FlowTracker()
    for i in range(10_100):
        src = f"10.{i >> 16}.{i >> 8 & 255}.{i & 255}"
        t.observe(tcp(1, src, B, 50000, 80, ["ack"]))
        t.observe(tcp(1, B, src, 80, 50000, ["rst"]))
    ack_scan(t, 5000, src="10.200.0.1", dst=C)
    assert len(t.resets) == 10_000 and all(len(v) <= 4096 for v in t.resets.values())


# ------------------------------------------------------------------ DNS names in one flow
def tunnel_names(n):
    import random
    rng = random.Random(5)
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"
    return ["".join(rng.choice(digits) for _ in range(40)) + f".{i:x}.tunnel.example" for i in range(n)]


def test_a_flow_keeps_every_distinct_dns_name_with_its_time():
    names = tunnel_names(40)
    pk = [p for i, n in enumerate(names) for p in (udp(1 + i / 10, A, B, 5353, 53, n), udp(1 + i / 10, B, A, 53, 5353))]
    pk += [udp(9, A, B, 5353, 53, names[0])]           # asked again: kept once, at its first time
    (f,) = run(FlowTracker(), pk)
    assert f["dns_query"] == names[0] and [q for _, q in f["dns_queries"]] == names
    assert f["dns_queries"][0][0] == 1 and f["dns_queries"][-1][0] == pytest.approx(4.9)


def test_dns_names_kept_for_one_flow_are_bounded_and_single_names_send_no_list():
    pk = [udp(1 + i / 1000, A, B, 5353, 53, n) for i, n in enumerate(tunnel_names(MAX_QUERIES + 50))]
    (f,) = run(FlowTracker(), pk)
    assert len(f["dns_queries"]) == MAX_QUERIES
    (f,) = run(FlowTracker(), [udp(1, A, B, 5353, 53, "www.lab.test"), udp(1, B, A, 53, 5353)])
    assert f["dns_queries"] is None and f["dns_query"] == "www.lab.test"


def dns_flow(names, t0=1000.0):
    return {"proto_udp": 1, "fwd_pkts": len(names), "bwd_pkts": len(names), "duration_ms": 1000}, \
        [[t0 + i * 0.1, n] for i, n in enumerate(names)]


def test_a_tunnel_that_keeps_one_port_alerts():
    feats, queries = dns_flow(tunnel_names(40))
    v = ProtectionEngine().check(A, B, 53, feats, ts=1000, outcome="answered", dns_query=queries[0][1],
                                 dns_queries=queries)
    assert (v.detector, v.action) == ("dns_tunnel", "MONITOR")
    # round 4's rule saw only the first name of the flow
    assert ProtectionEngine().check(A, B, 53, feats, ts=1000, outcome="answered", dns_query=queries[0][1]) is None


@pytest.mark.parametrize("names", [
    [f"www{i}.lab.test" for i in range(200)],                           # short names
    [f"{'a' * 30}{i}.cdn.example" for i in range(200)],                 # long but not random
    tunnel_names(29),                                                    # too few
])
def test_normal_names_in_one_flow_do_not_alert(names):
    feats, queries = dns_flow(names)
    assert ProtectionEngine().check(A, B, 53, feats, ts=1000, outcome="answered", dns_queries=queries) is None


def test_names_are_counted_within_the_window():
    names = tunnel_names(40)
    feats, _ = dns_flow(names)
    spread = [[1000 + i * 3.0, n] for i, n in enumerate(names)]         # 40 names over two minutes
    assert ProtectionEngine().check(A, B, 53, feats, ts=1000, outcome="answered", dns_queries=spread) is None


@pytest.mark.parametrize("bad", ["name", [["x"]], [[1, None]], [None], [[float("inf"), 5]], {"a": 1}])
def test_malformed_dns_names_are_ignored(bad):
    feats, _ = dns_flow(["a"])
    assert ProtectionEngine().check(A, B, 53, feats, ts=1000, outcome="answered", dns_queries=bad) is None


# ------------------------------------------------------------------ through the API
def test_the_api_accepts_the_new_fields_and_applies_the_rules(api):
    tok = api.tok["collector"]
    _, queries = dns_flow(tunnel_names(40), t0=1_700_000_000)
    flow = {"src_ip": "198.51.100.60", "dst_ip": "10.20.0.53", "dst_port": 53, "outcome": "answered",
            "ts": 1_700_000_000, "dns_query": queries[0][1], "dns_queries": queries,
            "features": {"proto_udp": 1, "fwd_pkts": 40, "bwd_pkts": 40, "duration_ms": 4000}}
    got = api.post("/api/v1/flows", json=[flow], headers=tok)
    assert got.status_code == 200 and any(e["label"] == "DNS_TUNNEL" for e in got.json())
    busy = [{"src_ip": "198.51.100.61", "dst_ip": "10.20.0.80", "dst_port": 80, "outcome": "established",
             "ts": 1_700_000_000 + i, "turns": 60, "features": {"proto_tcp": 1, "fwd_pkts": 120, "bwd_pkts": 200,
                                                                 "syn_cnt": 1, "ack_cnt": 320, "duration_ms": 2000}}
            for i in range(3)]
    got = api.post("/api/v1/flows", json=busy, headers=tok)
    assert got.status_code == 200 and any(e["label"] == "DOS" for e in got.json())
    for bad in ({"turns": -1}, {"dns_queries": [[1, "x" * 300]]}, {"dns_queries": [[1, "a"]] * 257}):
        assert api.post("/api/v1/flows", json=[{**flow, **bad}], headers=tok).status_code == 422
    obs = {"kind": "reset_probes", "src_ip": "198.51.100.62", "count": 200, "seconds": 5}
    r = api.post("/api/v1/sensor/report", headers=tok, json={"sensor": "gw", "kind": "inline", "stats": {"packets": 1},
                                                             "observations": [obs]})
    assert r.status_code == 200
    rules = [x for x in api.get("/api/v1/rules", headers=api.tok["root"]).json() if x["src_ip"] == "198.51.100.62"]
    assert rules == []      # an ACK scan only alerts
