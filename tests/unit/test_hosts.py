"""Admin host-management: inventory, trust (allowlist), block/isolate, forget."""
import os

import pytest

from ngfw.data.synthetic import TrafficGenerator
from ngfw.firewall.hosts import HostRegistry
from ngfw.firewall.pipeline import NGFW
from ngfw.models.engine import DetectionEngine
from ngfw.state.store import MemoryStore

POLICY = os.path.join(os.path.dirname(__file__), "..", "..", "config", "policy.yaml")


# ---- HostRegistry unit tests (no model needed) ---------------------------------------------
def test_registry_trust_persists_in_store():
    store = MemoryStore()
    reg = HostRegistry(store=store)
    assert not reg.is_trusted("1.2.3.4")
    reg.trust("1.2.3.4", by="alice")
    assert reg.is_trusted("1.2.3.4")
    # a fresh registry on the same store sees the trust (shared/authoritative)
    assert HostRegistry(store=store).is_trusted("1.2.3.4")
    reg.untrust("1.2.3.4")
    assert not reg.is_trusted("1.2.3.4")


def test_registry_inventory_and_eviction():
    reg = HostRegistry(store=None, max_hosts=20)
    for i in range(100):
        reg.observe_event({"type": "flow", "src_ip": f"10.0.0.{i}", "dst_ip": "10.20.0.10",
                           "src_segment": "corp", "dst_segment": "servers", "ts": 1000 + i,
                           "bytes": 100, "threat_score": 0.9 if i == 50 else 0.0,
                           "label": "PORTSCAN" if i == 50 else "BENIGN", "action": "BLOCK"})
    assert reg.count() <= 20                      # bounded
    recs = reg.records()
    assert all("attack_types" in r and isinstance(r["attack_types"], list) for r in recs)


# ---- pipeline integration (tiny trained model) ---------------------------------------------
@pytest.fixture(scope="module")
def pipe(tmp_path_factory):
    from ngfw.data.preprocess import Preprocessor, make_splits
    df, S = TrafficGenerator(seed=3).dataset(2500)
    pre = Preprocessor()
    sp = make_splits(df, S, pre, seed=0)
    eng = DetectionEngine.train(sp, pre, members=["cnn", "ae"], epochs=2)
    d = tmp_path_factory.mktemp("m")
    eng.save(str(d))
    n = NGFW(DetectionEngine.load(str(d)), POLICY, audit_path=str(tmp_path_factory.mktemp("a") / "a.jsonl"))
    df2, S2 = TrafficGenerator(seed=11).dataset(500)
    n.process(df2, S2)
    return n


def test_inventory_populated(pipe):
    inv = pipe.host_inventory()
    assert len(inv) > 0
    h = inv[0]
    for k in ("ip", "segment", "flows", "max_threat", "status", "trusted", "blocked", "rules"):
        assert k in h


def test_block_then_unblock(pipe):
    ip = "203.0.113.77"
    pipe.hosts.observe_event({"type": "flow", "src_ip": ip, "dst_ip": "10.20.0.10", "src_segment": "internet",
                              "dst_segment": "servers", "ts": 1.0, "bytes": 10, "threat_score": 0.1,
                              "label": "BENIGN", "action": "ALLOW"})
    res = pipe.block_host(ip, by="bob")
    assert res["blocked"] and res["rule_id"]
    assert any(h["ip"] == ip and h["blocked"] for h in pipe.host_inventory())
    # a blocked source is dropped on the fast path (no AI inference)
    import numpy as np
    import pandas as pd
    row = {"src_ip": ip, "dst_ip": "10.20.0.10", "dst_port": 22, "user": "-", "ts": 2.0}
    ev = pipe.process(pd.DataFrame([row]), np.zeros((1, 32, 2), np.float32))
    assert ev[0]["action"] in ("BLOCK", "ISOLATE")
    out = pipe.unblock_host(ip, by="bob")
    assert out["removed_rules"] and not any(h["ip"] == ip and h["blocked"] for h in pipe.host_inventory())


def test_trust_forces_allow_and_clears_blocks(pipe):
    import numpy as np
    import pandas as pd
    ip = "203.0.113.88"
    pipe.block_host(ip, by="bob")                 # first blocked...
    pipe.trust_host(ip, by="carol")               # ...then trusted: block must be cleared
    assert pipe.hosts.is_trusted(ip)
    assert not any(h["ip"] == ip and h["blocked"] for h in pipe.host_inventory())
    # even an attack-looking flow from a trusted source is allowed and not inspected
    scan = {"src_ip": ip, "dst_ip": "10.20.0.10", "dst_port": 23, "user": "-", "ts": 3.0,
            "fwd_pkts": 1, "syn_cnt": 1, "proto_tcp": 1}
    ev = pipe.process(pd.DataFrame([scan]), np.zeros((1, 32, 2), np.float32))
    assert ev[0]["action"] == "ALLOW" and ev[0].get("trusted") is True


def test_forget_removes_host(pipe):
    ip = "203.0.113.99"
    pipe.hosts.observe_event({"type": "flow", "src_ip": ip, "dst_ip": "10.20.0.10", "src_segment": "internet",
                              "dst_segment": "servers", "ts": 1.0, "bytes": 10, "threat_score": 0.1,
                              "label": "BENIGN", "action": "ALLOW"})
    assert any(h["ip"] == ip for h in pipe.host_inventory())
    pipe.forget_host(ip)
    assert not any(h["ip"] == ip for h in pipe.host_inventory())
