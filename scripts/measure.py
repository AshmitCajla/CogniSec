"""Measure this version on this machine. Prints JSON, and never extrapolates.

  python -m scripts.measure > measurements.json

Traffic is synthetic. Speed depends on the machine, and accuracy here says nothing about
accuracy on a real network. Kernel timings need root, nftables and an isolated network
namespace (CS_KERNEL_LAB=1). Otherwise they are reported as blocked.
"""
from __future__ import annotations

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

MODEL = os.getenv("NGFW_MODEL_DIR", "artifacts/model")
SEED = 20261130        # never used for training (that used 7)


def pcts(ms) -> dict:
    return {"n": len(ms), "p50_ms": round(float(np.percentile(ms, 50)), 2),
            "p95_ms": round(float(np.percentile(ms, 95)), 2), "p99_ms": round(float(np.percentile(ms, 99)), 2)}


def rss_mb() -> float:
    with open("/proc/self/statm") as f:
        return round(int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE") / 1e6, 1)


def detection(eng, df, S) -> dict:
    t = time.perf_counter()
    dets = eng.predict(df, S)
    dt = time.perf_counter() - t
    y = (df.label != "BENIGN").to_numpy()
    p = np.array([d.label != "BENIGN" for d in dets])
    tp, fp, fn, tn = (int(x) for x in ((p & y).sum(), (p & ~y).sum(), (~p & y).sum(), (~p & ~y).sum()))
    pr, rc = tp / (tp + fp), tp / (tp + fn)
    return {"flows": len(df), "tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(pr, 4),
            "recall": round(rc, 4), "f1": round(2 * pr * rc / (pr + rc), 4),
            "false_positive_rate": round(fp / (fp + tn), 4), "flows_per_second": round(len(df) / dt)}


def api_load(df, S) -> dict:
    from fastapi.testclient import TestClient
    d = tempfile.mkdtemp()
    os.environ.update(SIM_AUTOSTART="0", NGFW_STATE="sqlite", NGFW_STATE_PATH=f"{d}/s.db", NGFW_MODE="shadow",
                      NGFW_AUDIT=f"{d}/audit.jsonl", NGFW_AUDIT_KEY="k" * 40, NGFW_PROTECTIONS="0")
    os.environ.pop("BOOTSTRAP_ADMIN", None)
    from ngfw.api import server
    from ngfw.data.schema import TABULAR_FEATURES
    from ngfw.security.ratelimit import TokenBucket
    TokenBucket.allow = lambda *a, **k: True            # measure the service, not its rate limiter
    ben = df[df.label == "BENIGN"].head(2000)
    flows = [{"src_ip": r.src_ip, "dst_ip": r.dst_ip, "dst_port": int(r.dst_port),
              "features": {k: float(getattr(r, k)) for k in TABULAR_FEATURES}} for r in ben.itertuples()]
    out = {}
    with TestClient(server.app) as c:
        h = {"X-API-Key": server.state["identity"].issue_api_key("bench", "admin")}
        before = rss_mb()

        def post(batch):
            t = time.perf_counter()
            r = c.post("/api/v1/flows", json=batch, headers=h)
            return r.status_code, (time.perf_counter() - t) * 1000

        for size, workers in ((1, 1), (100, 1), (100, 8)):
            batches = [flows[i % 1900:i % 1900 + size] for i in range(0, 40 * size, size)]
            t = time.perf_counter()
            with ThreadPoolExecutor(workers) as ex:
                res = list(ex.map(post, batches))
            dt = time.perf_counter() - t
            ok = [ms for code, ms in res if code == 200]
            out[f"ingest_batch{size}_clients{workers}"] = {
                **pcts(ok), "failed": len(res) - len(ok), "flows_per_second": round(len(ok) * size / dt)}
        for path in ("/api/v1/summary", "/api/v1/hosts", "/api/v1/alerts", "/api/v1/rules"):
            ms = []
            for _ in range(40):
                t = time.perf_counter()
                assert c.get(path, headers=h).status_code == 200
                ms.append((time.perf_counter() - t) * 1000)
            out[f"GET {path}"] = pcts(ms)
        for _ in range(100):
            post(flows[:100])
        out["memory_mb"] = {"after_start": before, "after_about_18000_flows": rss_mb()}
    return out


def packet_path() -> dict:
    from scapy.layers.inet import IP, TCP

    from ngfw.dataplane.flowtracker import Packet
    from ngfw.dataplane.inline import InlineEngine
    from ngfw.dataplane.nfqueue import _parse
    raw = bytes(IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80, flags="PA") / (b"x" * 400))
    n = 5000
    t = time.perf_counter()
    for _ in range(n):
        _parse(IP(raw))
    parse = n / (time.perf_counter() - t)
    eng, n = InlineEngine(), 50_000
    pk = [Packet(i / 1e3, f"10.0.{i % 200}.1", "10.1.0.1", 1024 + i % 400, 80, "tcp", 400, syn=True) for i in range(n)]
    t = time.perf_counter()
    for p in pk:
        eng.on_packet(p)
    return {"parse_packets_per_second": round(parse), "decide_packets_per_second": round(n / (time.perf_counter() - t)),
            "note": "single process, measured in isolation, without the kernel queue"}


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
    from ngfw import __version__
    from ngfw.data.synthetic import TrafficGenerator
    from ngfw.models.engine import DetectionEngine
    df, S = TrafficGenerator(seed=SEED).dataset(6000)
    # First, in a process that has done nothing else. Otherwise the model tests below inflate memory use.
    api = api_load(df, S)
    eng = DetectionEngine.load(MODEL)
    res = {"version": __version__, "model": eng.manifest["model_version"],
           "machine": {"platform": platform.platform(), "cpus": os.cpu_count(), "python": platform.python_version()},
           "detection_synthetic_unseen_seed": {"seed": SEED, "pytorch": detection(eng, df, S)}}
    if os.path.exists(os.path.join(MODEL, "onnx", "cnn.onnx")):
        from ngfw.serving.onnx_engine import OnnxDetectionEngine
        for gnn in (True, False):
            e = OnnxDetectionEngine(MODEL, use_gnn=gnn)
            res["detection_synthetic_unseen_seed"][f"onnx_{'with' if gnn else 'without'}_gnn"] = detection(e, df, S)
            same = np.mean([a.label == b.label for a, b in zip(eng.predict(df, S), e.predict(df, S))])
            res["detection_synthetic_unseen_seed"][f"label_agreement_{'with' if gnn else 'without'}_gnn"] = round(float(same), 4)
    res["packet_path"] = packet_path()
    res["kernel"] = kernel()
    res["api"] = api
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
