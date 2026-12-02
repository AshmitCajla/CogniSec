"""Deterministic protection engine + input-hardening tests (no model, no network)."""

import pytest

from ngfw.firewall.protections import ProtectionConfig, ProtectionEngine


def _probe(port, proto="tcp"):
    # a tiny no-data flow, the signature of a scan probe / half-open connect
    f = {"fwd_pkts": 1, "bwd_pkts": 0, "fwd_bytes": 60, "bwd_bytes": 0, "syn_cnt": 1, "ack_cnt": 0}
    f["proto_udp"], f["proto_tcp"] = (1, 0) if proto == "udp" else (0, 1)
    return f


def test_port_scan_blocks():
    e = ProtectionEngine(ProtectionConfig(scan_distinct_ports=15, window_s=10))
    v = None
    for p in range(1, 20):  # 19 distinct ports from one source, fast
        v = e.check("10.0.0.9", "10.0.0.1", p, _probe(p), ts=1000.0 + p * 0.01)
    assert v is not None and v.action == "BLOCK" and v.label == "PORTSCAN"
    assert e.stats["PORTSCAN"] >= 1


def test_horizontal_scan_blocks_on_distinct_hosts():
    e = ProtectionEngine(ProtectionConfig(scan_distinct_hosts=15, scan_distinct_ports=999, window_s=10))
    v = None
    for h in range(1, 20):
        v = e.check("10.0.0.9", f"10.0.0.{h}", 445, _probe(445), ts=2000.0 + h * 0.01)
    assert v is not None and v.label == "PORTSCAN"


def test_syn_flood_blocks():
    e = ProtectionEngine(ProtectionConfig(syn_flood_count=100, scan_distinct_ports=10_000,
                                          scan_distinct_hosts=10_000, conn_flood_count=10_000, window_s=10))
    v = None
    for i in range(120):  # same port so it is not a scan; half-open => SYN flood
        v = e.check("10.0.0.5", "10.0.0.1", 80, _probe(80), ts=3000.0 + i * 0.01)
    assert v is not None and v.action == "BLOCK" and v.label == "DDOS" and v.detector == "syn_flood"


def test_brute_force_blocks():
    e = ProtectionEngine(ProtectionConfig(brute_force_count=12, brute_force_window_s=30,
                                          scan_distinct_ports=10_000, syn_flood_count=10_000))
    v = None
    for i in range(13):  # repeated hits on SSH
        f = {"fwd_pkts": 20, "bwd_pkts": 18, "fwd_bytes": 2200, "bwd_bytes": 2000,
             "syn_cnt": 1, "ack_cnt": 19, "proto_tcp": 1, "proto_udp": 0}
        v = e.check("10.0.0.7", "10.0.0.1", 22, f, ts=4000.0 + i * 0.5)
    assert v is not None and v.action == "BLOCK" and v.label == "BRUTEFORCE"


def test_conn_flood_rate_limits():
    e = ProtectionEngine(ProtectionConfig(conn_flood_count=150, syn_flood_count=10_000,
                                          scan_distinct_ports=10_000, scan_distinct_hosts=10_000, window_s=10))
    v = None
    for i in range(160):  # established conns (not half-open, not a scan) -> volumetric
        f = {"fwd_pkts": 10, "bwd_pkts": 10, "fwd_bytes": 5000, "bwd_bytes": 5000,
             "syn_cnt": 1, "ack_cnt": 9, "proto_tcp": 1, "proto_udp": 0}
        v = e.check("10.0.0.8", "10.0.0.1", 443, f, ts=5000.0 + i * 0.01)
    assert v is not None and v.action == "RATE_LIMIT" and v.label == "DOS"


def test_udp_flood_rate_limits():
    e = ProtectionEngine(ProtectionConfig(udp_flood_count=200, scan_distinct_ports=10_000,
                                          scan_distinct_hosts=10_000, conn_flood_count=10_000, window_s=10))
    v = None
    for i in range(210):
        f = {"fwd_pkts": 1, "bwd_pkts": 0, "fwd_bytes": 1200, "bwd_bytes": 0, "proto_udp": 1, "proto_tcp": 0}
        v = e.check("10.0.0.6", "10.0.0.1", 53, f, ts=6000.0 + i * 0.01)
    assert v is not None and v.action == "RATE_LIMIT" and v.label == "DDOS"


def test_benign_traffic_never_trips():
    e = ProtectionEngine(ProtectionConfig())
    for i in range(50):  # normal HTTPS browsing to a handful of hosts
        f = {"fwd_pkts": 14, "bwd_pkts": 12, "fwd_bytes": 3100, "bwd_bytes": 2400,
             "syn_cnt": 1, "ack_cnt": 13, "proto_tcp": 1, "proto_udp": 0}
        assert e.check("10.0.0.20", f"93.184.{i % 3}.1", 443, f, ts=7000.0 + i * 2.0) is None


def test_window_expiry_resets_scan():
    # this covers the 10-second window alone; the slow-scan detector has its own tests
    e = ProtectionEngine(ProtectionConfig(scan_distinct_ports=15, window_s=10, slow_scan_failures=0))
    # probes spread far enough apart that the window never holds 15 at once
    for p in range(1, 30):
        v = e.check("10.0.0.30", "10.0.0.1", p, _probe(p), ts=8000.0 + p * 5.0)
        assert v is None


def test_sources_are_memory_bounded():
    e = ProtectionEngine(ProtectionConfig(max_sources=100))
    for i in range(500):
        e.check(f"10.1.{i // 256}.{i % 256}", "10.0.0.1", 80, _probe(80), ts=9000.0 + i * 0.001)
    assert e.tracked_sources <= 100


def test_housekeeping_prunes_stale():
    e = ProtectionEngine(ProtectionConfig(window_s=10, brute_force_window_s=10))
    e.check("10.0.0.40", "10.0.0.1", 80, _probe(80), ts=10_000.0)
    assert e.tracked_sources == 1
    assert e.housekeeping(now=10_100.0) == 1
    assert e.tracked_sources == 0


def test_disabled_engine_is_passthrough():
    e = ProtectionEngine(ProtectionConfig(enabled=False, scan_distinct_ports=2))
    for p in range(10):
        assert e.check("10.0.0.50", "10.0.0.1", p, _probe(p)) is None


def test_config_from_env():
    c = ProtectionConfig.from_env({"NGFW_PROTECTIONS": "1", "NGFW_PROT_SCAN_DISTINCT_PORTS": "7"})
    assert c.enabled and c.scan_distinct_ports == 7
    assert ProtectionConfig.from_env({"NGFW_PROTECTIONS": "0"}).enabled is False


# -- input hardening (pydantic model bounds) ---------------------------------------------
def test_flowin_rejects_oversized_input():
    from pydantic import ValidationError

    from ngfw.api.server import MAX_FEATURES, MAX_SEQ_LEN, FlowIn

    FlowIn(src_ip="1.2.3.4", dst_ip="5.6.7.8", dst_port=443)  # baseline ok
    with pytest.raises(ValidationError):
        FlowIn(src_ip="1.2.3.4", dst_ip="5.6.7.8", dst_port=70000)             # bad port
    with pytest.raises(ValidationError):
        FlowIn(src_ip="1.2.3.4", dst_ip="5.6.7.8", dst_port=443,
               packet_sizes=[0.0] * (MAX_SEQ_LEN + 1))                          # oversized list
    with pytest.raises(ValidationError):
        FlowIn(src_ip="1.2.3.4", dst_ip="5.6.7.8", dst_port=443,
               features={str(i): 1.0 for i in range(MAX_FEATURES + 1)})         # too many features


# -- rules added after round 3 (designed on studied sessions; see EXPERIMENTAL_METHODOLOGY round 4) --

def _tcp(fwd_data, bwd_data, secs, pkts=10):
    return {"proto_tcp": 1, "proto_udp": 0, "fwd_pkts": pkts, "bwd_pkts": pkts, "fwd_bytes": fwd_data + 40 * pkts,
            "bwd_bytes": bwd_data + 40 * pkts, "fwd_data_bytes": fwd_data, "bwd_data_bytes": bwd_data,
            "duration_ms": secs * 1000, "syn_cnt": 1, "ack_cnt": pkts}


def test_a_udp_flood_inside_one_flow_is_rate_limited_and_a_busy_answered_stream_is_not():
    e = ProtectionEngine()
    one_way = {"proto_udp": 1, "proto_tcp": 0, "fwd_pkts": 1043, "bwd_pkts": 0, "pkts_per_s": 449}
    v = e.check("10.0.0.7", "10.0.0.1", 8016, one_way, ts=1.0, outcome="one_way")
    assert (v.action, v.detector) == ("RATE_LIMIT", "udp_flow_flood")
    answered = {**one_way, "bwd_pkts": 900}
    assert e.check("10.0.0.8", "10.0.0.1", 5004, answered, ts=2.0, outcome="answered") is None
    slow = {**one_way, "pkts_per_s": 20}
    assert e.check("10.0.0.9", "10.0.0.1", 514, slow, ts=3.0, outcome="one_way") is None


def test_many_connections_to_one_server_are_a_flood_but_browsing_many_servers_is_not():
    e = ProtectionEngine()
    v = None
    for i in range(100):
        v = e.check("10.0.0.7", "10.0.0.1", 80, _tcp(98, 852, 0.005), ts=10 + i * 0.05, outcome="established") or v
    assert v is not None and (v.action, v.detector) == ("RATE_LIMIT", "target_flood")
    e = ProtectionEngine()
    assert all(e.check("10.0.0.8", f"10.0.1.{i % 200}", 443, _tcp(500, 9000, 0.3), ts=10 + i * 0.05,
                       outcome="established") is None for i in range(300))


def test_slow_requests_raise_an_alert_and_a_few_long_polls_do_not():
    e = ProtectionEngine()
    verdicts = [e.check("10.0.0.7", "10.0.0.1", 80, _tcp(160, 149, 14), ts=100 + i * 0.1, outcome="established")
                for i in range(30)]
    assert [v.detector for v in verdicts if v] == ["slow_request"] and verdicts[-1].action == "MONITOR"
    e = ProtectionEngine()
    assert all(e.check("10.0.0.8", "10.0.0.1", 8080, _tcp(160, 149, 14), ts=100 + i, outcome="established") is None
               for i in range(24))
    # a long download is not slow: the server sent plenty
    e = ProtectionEngine()
    assert all(e.check("10.0.0.9", "10.0.0.1", 80, _tcp(160, 900_000, 30), ts=100 + i, outcome="established") is None
               for i in range(40))


def test_a_few_short_ssh_sessions_raise_an_alert_before_the_brute_force_block():
    e = ProtectionEngine()
    vs = [e.check("10.0.0.7", "10.0.0.1", 22, _tcp(1700, 2100, 0.6), ts=200 + i * 8, outcome="established")
          for i in range(6)]
    assert vs[-1] is not None and (vs[-1].action, vs[-1].detector) == ("MONITOR", "bruteforce_suspect")
    assert all(v is None for v in vs[:-1])


def test_the_new_actions_are_configurable_and_checked():
    assert ProtectionConfig.from_env({"NGFW_PROT_SLOW_REQUEST_ACTION": "block"}).slow_request_action == "BLOCK"
    with pytest.raises(ValueError):
        ProtectionConfig.from_env({"NGFW_PROT_SLOW_REQUEST_ACTION": "drop"})
    with pytest.raises(ValueError):
        ProtectionConfig.from_env({"NGFW_PROT_TARGET_FLOOD_COUNT": "0"})
