"""Generous limits that catch serious slowdowns. They are not benchmarks: scripts/measure.py measures
performance, and docs/TEST_REPORTS.md reports it. Results depend on the computer."""
import time

import numpy as np
import pandas as pd

from ngfw.data.features import FeatureBuilder
from ngfw.dataplane.flowtracker import Packet
from ngfw.dataplane.inline import InlineEngine
from ngfw.firewall.enforcer import Enforcer
from ngfw.firewall.protections import ProtectionConfig, ProtectionEngine

FEATS = {"proto_tcp": 1, "fwd_pkts": 6, "bwd_pkts": 5, "duration_ms": 120}


def rate(n, fn):
    t = time.perf_counter()
    for i in range(n):
        fn(i)
    return n / (time.perf_counter() - t)


def test_packet_decisions_stay_fast_during_a_flood_from_one_source():
    """v1.2.0 rescanned its whole window for every flow, so a flood slowed itself and everyone else."""
    e = InlineEngine(enforcer=Enforcer(), protection=ProtectionEngine(ProtectionConfig()))
    e.fw.check = lambda *a: None        # worst case: the source is never blocked (for example, in shadow mode)
    e._install = lambda *a: False
    r = rate(20_000, lambda i: e.on_packet(Packet(1000 + i / 5000, "198.51.100.1", "10.0.0.1", 1024 + i % 60000, 80,
                                                  "tcp", 60, syn=True, payload=0)))
    print(f"\n{r:.0f} packets/s")
    assert r > 1000


def test_many_different_sources_stay_fast():
    e = ProtectionEngine(ProtectionConfig())
    r = rate(30_000, lambda i: e.check(f"10.{i % 200}.{i % 251}.1", "10.0.0.1", i % 65535, FEATS, ts=1000 + i / 1000,
                                       outcome="refused"))
    print(f"\n{r:.0f} flows/s")
    assert r > 3000


def test_context_stays_fast_for_one_very_busy_source():
    b = FeatureBuilder()
    r = rate(4000, lambda i: b.build("10.0.0.1", f"10.1.{i % 250}.1", i % 65535, 1000 + i / 100, FEATS, "refused"))
    print(f"\n{r:.0f} flows/s")
    assert r > 100


def test_the_shipped_model_scores_a_batch_quickly():
    from ngfw.models.flow_engine import FlowEngine
    e = FlowEngine.load("artifacts/flow_model")
    rows = pd.DataFrame([{"src_ip": f"10.0.0.{i % 50}", "dst_ip": "10.1.0.1", "dst_port": 443, "ts": 1000 + i,
                          "outcome": "established", **FEATS} for i in range(100)])
    e.predict(rows)
    times = []
    for _ in range(5):
        t = time.perf_counter()
        e.predict(rows)
        times.append(time.perf_counter() - t)
    print(f"\n{np.median(times) * 10:.2f} ms per flow in batches of 100")
    assert np.median(times) < 2.0
