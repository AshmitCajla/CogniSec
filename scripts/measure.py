"""Measure this version on this machine. Prints JSON, and never extrapolates.

  python -m scripts.measure [--soak SECONDS] > measurements.json

This measures speed and memory, not accuracy (see docs/AI_MODEL_VALIDATION.md). Results depend on
the machine, and are wrong if it sleeps or is busy. The load client runs in the same process as the
service, so the real service can be faster. Kernel timings need root, nftables and an isolated
network namespace (CS_KERNEL_LAB=1). Otherwise they are reported as blocked.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import platform
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
logging.disable(logging.CRITICAL)

import numpy as np  # noqa: E402

rng = np.random.default_rng(0)


def pcts(ms) -> dict:
    return {"n": len(ms), "p50_ms": round(float(np.percentile(ms, 50)), 2),
            "p95_ms": round(float(np.percentile(ms, 95)), 2), "p99_ms": round(float(np.percentile(ms, 99)), 2)}


def rss_mb() -> float:
    with open("/proc/self/statm") as f:
        return round(int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE") / 1e6, 1)


def flow(i: int) -> dict:
    """An ordinary flow, as our sensors send it."""
    up, down = float(rng.integers(100, 3000)), float(rng.integers(500, 60000))
    n = 6 + int(down / 1400)
    return {"src_ip": f"10.{i % 4}.{i % 200}.{i % 250 + 1}", "dst_ip": f"93.184.{i % 40}.{i % 250 + 1}",
            "dst_port": 443, "outcome": "established", "dns_query": None,
            "packet_sizes": [60.0, -60.0, 52.0, 600.0, -1452.0], "packet_iats_ms": [0.0, 12.0, 0.1, 1.0, 14.0],
            "features": {"duration_ms": float(rng.integers(20, 3000)), "fwd_pkts": n, "bwd_pkts": n,
                         "fwd_bytes": up + 52 * n, "bwd_bytes": down + 52 * n, "fwd_data_bytes": up, "bwd_data_bytes": down,
                         "iat_mean_ms": 11.0, "iat_std_ms": 9.0, "iat_max_ms": 60.0, "fin_cnt": 2, "rst_cnt": 0,
                         "psh_cnt": 4, "syn_cnt": 2, "ack_cnt": 2 * n, "proto_tcp": 1.0, "proto_udp": 0.0}}


def api_load(soak: int) -> dict:
    from fastapi.testclient import TestClient
    d = tempfile.mkdtemp()
    os.environ.update(SIM_AUTOSTART="0", NGFW_STATE="sqlite", NGFW_STATE_PATH=f"{d}/s.db", NGFW_MODE="shadow",
                      NGFW_AUDIT=f"{d}/audit.jsonl", NGFW_AUDIT_KEY="k" * 40, NGFW_DETECTOR="flow", NGFW_MIN_FREE_MB="0")
    for k in ("BOOTSTRAP_ADMIN", "AUTH_DISABLED", "NGFW_MODEL_DIR"):
        os.environ.pop(k, None)
    from ngfw.api import server
    from ngfw.security.ratelimit import TokenBucket
    TokenBucket.allow = lambda *a, **k: True            # measure the service, not its rate limiter
    flows = [flow(i) for i in range(4000)]
    out = {"model": None, "protection_rules": "on"}
    with TestClient(server.app) as c:
        out["model"] = server.ngfw().engine.manifest["model_version"]
        assert server.ngfw().flow_model
        key = server.state["identity"]
        h, admin = {"X-API-Key": key.issue_api_key("bench", "collector")}, {"X-API-Key": key.issue_api_key("b", "admin")}
        before = rss_mb()

        def post(batch):
            t = time.perf_counter()
            r = c.post("/api/v1/flows", json=batch, headers=h)
            return r.status_code, (time.perf_counter() - t) * 1000
        post(flows[:100])
        for size, workers in ((1, 1), (100, 1), (100, 8)):
            batches = [flows[i % 3900:i % 3900 + size] for i in range(0, 60 * size, size)]
            t = time.perf_counter()
            with ThreadPoolExecutor(workers) as ex:
                res = list(ex.map(post, batches))
            dt = time.perf_counter() - t
            ok = [ms for code, ms in res if code == 200]
            out[f"ingest_batch{size}_clients{workers}"] = {
                **pcts(ok), "refused_or_failed": len(res) - len(ok), "flows_per_second": round(len(ok) * size / dt)}
        for path in ("/api/v1/summary", "/api/v1/hosts", "/api/v1/alerts", "/api/v1/rules", "/api/v1/firewall/states"):
            ms = []
            for _ in range(40):
                t = time.perf_counter()
                assert c.get(path, headers=admin).status_code == 200
                ms.append((time.perf_counter() - t) * 1000)
            out[f"GET {path}"] = pcts(ms)
        out["memory_mb"] = {"at_start": before, "after_the_tests_above": rss_mb()}
        if soak:
            out["sustained_load"] = sustained(soak, post, flows, server)
    return out


def sustained(seconds: int, post, flows, server) -> dict:
    """Steady load for a while, watching memory. Notices if the computer slept."""
    n, i, failed, ms, samples = server.ngfw(), 0, 0, [], []
    start, wall = time.monotonic(), time.time()
    errors = n.stats["model_errors"]
    next_sample, biggest_gap, last = 0.0, 0.0, wall
    while time.monotonic() - start < seconds:
        tick = time.perf_counter()
        code, took = post([{**f, "src_ip": f"10.{i % 250}.{k % 250}.{(i // 250) % 250 + 1}"} for k, f in
                           enumerate(flows[i * 37 % 3900:i * 37 % 3900 + 100])])
        failed += code != 200
        ms.append(took)
        i += 1
        now = time.time()
        biggest_gap, last = max(biggest_gap, now - last), now
        if time.monotonic() - start >= next_sample:
            samples.append([round(time.monotonic() - start), rss_mb()])
            next_sample += 30
        time.sleep(max(0.0, 0.5 - (time.perf_counter() - tick)))       # about 200 flows a second
    elapsed = time.monotonic() - start
    half = [m for t, m in samples if t >= elapsed / 2]
    return {"seconds": round(elapsed), "wall_clock_seconds": round(time.time() - wall),
            "longest_gap_between_batches_s": round(biggest_gap, 1),
            "slept_or_stalled": biggest_gap > 30, "flows": i * 100, "flows_per_second": round(i * 100 / elapsed),
            "failed_batches": failed, "batch_latency": pcts(ms), "memory_mb_every_30s": samples,
            "memory_growth_in_second_half_mb": round(half[-1] - half[0], 1) if len(half) > 1 else None,
            "model_errors": n.stats["model_errors"] - errors, "housekeeping_error": server.state.get("housekeeping_error")}


def model_only() -> dict:
    import pandas as pd

    from ngfw.models.flow_engine import FlowEngine
    e = FlowEngine.load(os.path.join("artifacts", "flow_model"))
    out = {"model": e.name, "file_kb": round(os.path.getsize("artifacts/flow_model/flow_model.joblib") / 1000)}
    for size in (1, 10, 100):
        rows = [pd.DataFrame([{**f, **f["features"], "ts": 1000.0 + i} for i, f in enumerate(flow(j * size + k) for k in
                              range(size))]) for j in range(40)]
        e.predict(rows[0])
        ms = []
        for df in rows:
            t = time.perf_counter()
            e.predict(df)
            ms.append((time.perf_counter() - t) * 1000)
        out[f"features_and_scoring_batch{size}"] = {**pcts(ms), "ms_per_flow": round(float(np.median(ms)) / size, 3)}
    return out


def packet_path() -> dict:
    from ngfw.dataplane.flowtracker import FlowTracker, Packet
    from ngfw.dataplane.inline import InlineEngine
    from ngfw.dataplane.packet import decode
    from ngfw.firewall.enforcer import Enforcer
    raw = bytes.fromhex("4500" "01c4" "0001" "0000" "4006" "0000" "0a000001" "0a000002"       # IPv4
                        "04d2" "0050" "00000000" "00000000" "8018" "2000" "0000" "0000"       # TCP
                        "0101080a0000000100000002") + b"x" * 400                               # options, data
    assert decode(raw)[0].payload == 400
    n = 100_000
    t = time.perf_counter()
    for _ in range(n):
        decode(raw)
    parse = n / (time.perf_counter() - t)
    out = {"parse_packets_per_second": round(parse),
           "note": "one process, without the kernel queue. Each packet is parsed and then decided, so use 'combined'."}
    for rules in (0, 100):
        fw = Enforcer()
        from ngfw.firewall.enforcer import Rule
        for k in range(rules):
            fw.add(Rule("BLOCK", src_ip=f"198.18.{k // 250}.{k % 250 + 1}"))
        eng, pk = InlineEngine(enforcer=fw, tracker=FlowTracker(signals=True)), []
        for c in range(2500):           # whole connections, not just their first packets
            a = dict(src=f"10.0.{c % 200}.1", dst="10.1.0.1", sport=1024 + c, dport=80, proto="tcp")
            b = dict(src="10.1.0.1", dst=a["src"], sport=80, dport=a["sport"], proto="tcp")
            for k, (who, size, data, flags) in enumerate((
                    (a, 60, 0, "syn"), (b, 60, 0, "syn ack"), (a, 52, 0, "ack"), (a, 452, 400, "ack psh"),
                    (b, 1452, 1400, "ack psh"), (a, 52, 0, "ack"), (a, 52, 0, "fin ack"), (b, 52, 0, "fin ack"))):
                pk.append(Packet(1000 + c / 50 + k / 1000, length=size, payload=data, **who, **{f: True for f in flags.split()}))
        pk.sort(key=lambda p: p.ts)
        t = time.perf_counter()
        for p in pk:
            eng.on_packet(p)
        decide = len(pk) / (time.perf_counter() - t)
        out[f"with_{rules}_rules"] = {"decide_packets_per_second": round(decide),
                                      "combined_packets_per_second": round(1 / (1 / parse + 1 / decide))}
        assert eng.stats["protection_drops"] == 0
    return out


def kernel() -> dict:
    if os.getenv("CS_KERNEL_LAB") != "1":
        return {"status": "blocked: run inside the kernel lab"}
    from ngfw.firewall.enforcer import Enforcer, Rule
    out = {}
    for count in (10, 100, 1000):
        fw = Enforcer("nftables", execute=True)
        for i in range(count):
            r = Rule("BLOCK", src_ip=f"198.18.{i // 250}.{i % 250 + 1}")
            fw.rules[r.rule_id] = r
        assert fw._push()
        ms = []
        for i in range(10):
            t = time.perf_counter()
            fw.add(Rule("BLOCK", src_ip=f"198.19.0.{i + 1}"), strict=True)
            ms.append((time.perf_counter() - t) * 1000)
        out[f"add_and_verify_with_{count}_rules"] = pcts(ms)
        fw.emergency_disable()
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--soak", type=int, default=0, help="seconds of steady load (default: none)")
    a = ap.parse_args()
    from ngfw import __version__
    started = time.time()
    # First, in a process that has done nothing else. Otherwise the tests below inflate memory use.
    api = api_load(a.soak)
    res = {"version": __version__, "started": time.strftime("%Y-%m-%d %H:%M", time.localtime(started)),
           "machine": {"platform": platform.platform(), "cpus": os.cpu_count(), "python": platform.python_version()},
           "model": model_only(), "packet_path": packet_path(), "kernel": kernel(), "api": api}
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
