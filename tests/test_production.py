"""Tests for the production hardening: shared state, security, safety, drift, secure
aggregation, threat intel, and the hardened API."""
import os

import numpy as np
import pytest


# ---- shared state store -------------------------------------------------------------
def test_memory_store_roundtrip_ttl():
    from ngfw.state.store import MemoryStore
    s = MemoryStore()
    s.hset("ns", "a", {"x": 1})
    assert s.hget("ns", "a")["x"] == 1
    assert s.incr("c", "k", 3) == 3 and s.incr("c", "k") == 4
    s.hset("ns", "b", {"y": 2}, ttl=1)
    assert s.hlen("ns") == 2
    import time
    time.sleep(1.1)
    assert s.expire_due("ns") == 1 and s.hget("ns", "b") is None


def test_bus_partition_stable():
    from ngfw.state.bus import partition
    assert partition("10.10.1.5", 8) == partition("10.10.1.5", 8)
    assert 0 <= partition("1.2.3.4", 8) < 8


def test_enforcer_store_backed_shared():
    from ngfw.state.store import MemoryStore
    from ngfw.firewall.enforcer import Enforcer, Rule
    s = MemoryStore()
    e1, e2 = Enforcer(store=s, cache_ttl=0), Enforcer(store=s, cache_ttl=0)
    e1.add(Rule("BLOCK", src_ip="9.9.9.9", ttl_seconds=60))
    assert e2.check("9.9.9.9", "10.0.0.1", 443).action == "BLOCK"
    e1.add(Rule("BLOCK", src_ip="8.8.8.8", ttl_seconds=1))
    import time
    time.sleep(1.1)
    e2.expire()
    assert e2.check("8.8.8.8", "10.0.0.1", 443) is None


# ---- security -----------------------------------------------------------------------
def test_auth_roles_and_keys():
    from ngfw.security.auth import Identity, make_token, _decode_local, ROLE_RANK
    idn = Identity()
    idn.add_user("a", "pw", "admin")
    assert idn.verify_user("a", "pw") == "admin"
    assert idn.verify_user("a", "x") is None
    k = idn.issue_api_key("collector", "viewer")
    assert idn.role_for_key(k) == "viewer" and idn.role_for_key("bad") is None
    p = _decode_local(make_token("a", "admin"))
    assert p.role == "admin"
    assert ROLE_RANK["admin"] > ROLE_RANK["analyst"] > ROLE_RANK["viewer"]


def test_rate_limiter_blocks_burst():
    from ngfw.security.ratelimit import TokenBucket
    b = TokenBucket(rate=1, burst=3)
    allowed = [b.allow("k") for _ in range(6)]
    assert allowed[:3] == [True, True, True] and not all(allowed)


# ---- safety -------------------------------------------------------------------------
def test_guardrails_protect_and_cap():
    from ngfw.soar.safety import SafetyController
    sc = SafetyController(mode="assisted")
    d, _ = sc.decide("isolate_internal_host", {}, {"src_ip": "10.30.0.10"})  # DB is protected
    assert d == "skip"
    d, pa = sc.decide("isolate_internal_host", {}, {"src_ip": "10.10.1.9"})  # queued for approval
    assert d == "queue" and pa.status == "pending"
    assert sc.approve(pa.id, "analyst").status == "approved"
    d, _ = sc.decide("block_source", {}, {"src_ip": "8.8.8.8"})  # safe -> auto
    assert d == "execute"


def test_shadow_mode_never_enforces():
    from ngfw.soar.safety import SafetyController
    assert SafetyController(mode="shadow").decide("block_source", {}, {"src_ip": "8.8.8.8"})[0] == "skip"


def test_blast_radius_cap():
    from ngfw.soar.safety import SafetyController
    sc = SafetyController(mode="autonomous")
    outs = [sc.decide("isolate_internal_host", {}, {"src_ip": f"10.10.1.{i}"})[0] for i in range(8)]
    assert outs.count("execute") == 5 and outs.count("skip") == 3


# ---- drift --------------------------------------------------------------------------
def test_drift_detects_shift():
    from ngfw.data.synthetic import TrafficGenerator
    from ngfw.mlops.drift import DriftBaseline, DriftMonitor
    df, _ = TrafficGenerator(seed=1).dataset(3000)
    base = DriftBaseline.fit(df)
    same, _ = TrafficGenerator(seed=2).dataset(2000)
    m = DriftMonitor(base)
    m.observe(same.to_dict("records"))
    assert not m.evaluate()["retrain_recommended"]
    shifted = same.copy()
    shifted["bytes_per_s"] *= 40
    shifted["fwd_pkts"] += 400
    shifted["duration_ms"] *= 15
    m2 = DriftMonitor(base)
    m2.observe(shifted.to_dict("records"))
    assert m2.evaluate()["retrain_recommended"]


# ---- secure aggregation -------------------------------------------------------------
def test_ecdh_masks_cancel_and_hide():
    from ngfw.federated.secure_agg import Participant, aggregate_masked
    nodes = [Participant(f"o{i}") for i in range(4)]
    peers = {n.node_id: n.pk for n in nodes}
    ups = [np.random.randn(500) for _ in range(4)]
    masked = [n.masked_update(u, peers) for n, u in zip(nodes, ups)]
    assert not np.allclose(masked[0], ups[0])  # individual update hidden
    assert np.allclose(aggregate_masked(masked), np.stack(ups).sum(0), atol=1e-6)
    a, b = Participant("a"), Participant("b")
    assert a.shared_seed(b.pk) == b.shared_seed(a.pk)  # real ECDH agreement


# ---- threat intel -------------------------------------------------------------------
def test_threat_intel_static(tmp_path):
    import json
    from ngfw.integrations.threatintel import ThreatIntel
    p = tmp_path / "ind.json"
    json.dump({"ips": ["45.9.1.2", "10.66.0.0/16"], "domains": ["evil.test"], "ja3": ["x"]}, open(p, "w"))
    os.environ["INTEL_STATIC"] = str(p)
    ti = ThreatIntel()
    ti.refresh()
    assert ti.is_bad_ip("45.9.1.2") and ti.is_bad_ip("10.66.5.5") and not ti.is_bad_ip("8.8.8.8")
    assert ti.is_bad_domain("a.evil.test") and not ti.is_bad_domain("good.test")
    assert ti.match({"src_ip": "1.1.1.1", "dst_ip": "45.9.1.2"}) == ["ip:45.9.1.2"]
    del os.environ["INTEL_STATIC"]


# ---- real-dataset loaders (skipped if data absent) ----------------------------------
def test_cicids_loader_if_present():
    path = os.path.join(os.path.dirname(__file__), "..", "data", "cicids2017")
    if not os.path.isdir(path):
        pytest.skip("CIC-IDS2017 data not present")
    from ngfw.data.loaders import load_cicids
    df, S = load_cicids(path, per_class_cap=500)
    from ngfw.data.schema import TABULAR_FEATURES
    assert "label" in df.columns and set(df["label"]) and df["bytes_per_s"].abs().sum() > 0
    assert set(["duration_ms", "fwd_pkts"]) <= set(df.columns)
