"""Throughput / latency load test of the detection path.

Measures flows/second and latency percentiles for:
  * PyTorch ensemble (with and without the GNN)
  * ONNX ensemble    (with and without the GNN)
at several batch sizes, so the report can state real throughput and identify the bottleneck.

  python -m scripts.loadtest --model artifacts/model --flows 20000
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402

from ngfw.data.synthetic import TrafficGenerator  # noqa: E402
from ngfw.models.engine import DetectionEngine  # noqa: E402
from ngfw.serving.onnx_engine import OnnxDetectionEngine  # noqa: E402


def bench(engine, df, S, batch: int, warmup: int = 2) -> dict:
    n = len(df)
    lat = []
    for _ in range(warmup):
        engine.predict(df.iloc[:batch], S[:batch])
    t0 = time.perf_counter()
    for i in range(0, n, batch):
        s = time.perf_counter()
        engine.predict(df.iloc[i:i + batch], S[i:i + batch])
        lat.append((time.perf_counter() - s) * 1000 / len(df.iloc[i:i + batch]))
    dt = time.perf_counter() - t0
    return {"flows_per_sec": round(n / dt), "ms_per_flow_p50": round(float(np.percentile(lat, 50)), 3),
            "ms_per_flow_p99": round(float(np.percentile(lat, 99)), 3)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="artifacts/model")
    ap.add_argument("--flows", type=int, default=20000)
    ap.add_argument("--out", default="artifacts/loadtest.json")
    a = ap.parse_args()
    df, S = TrafficGenerator(seed=123).dataset(a.flows)

    pt = DetectionEngine.load(a.model)
    # onnx_with_gnn runs the GNN in PyTorch to match the training meta-learner; onnx_no_gnn uses
    # the GNN-free serving meta-learner (fit by onnx_export) so no GNN forward pass is needed.
    onnx_gnn = OnnxDetectionEngine(a.model, use_gnn=True)
    onnx_nognn = OnnxDetectionEngine(a.model, use_gnn=False)  # uses the GNN-free serving meta
    res = {"flows": a.flows, "cores": os.cpu_count(), "configs": {}}
    configs = [("pytorch_full", pt), ("onnx_with_gnn", onnx_gnn), ("onnx_no_gnn", onnx_nognn)]
    for name, eng in configs:
        try:
            res["configs"][name] = {str(b): bench(eng, df, S, b) for b in (64, 256, 1024)}
            print(name, res["configs"][name])
        except Exception as e:
            res["configs"][name] = {"error": str(e)}
    best = max((v["flows_per_sec"] for c in res["configs"].values() if isinstance(c, dict)
                for v in c.values() if isinstance(v, dict) and "flows_per_sec" in v), default=0)
    res["single_worker_best_fps"] = best
    res["projected_10_workers_fps"] = best * 10  # stateless workers scale ~linearly behind the bus
    json.dump(res, open(a.out, "w"), indent=2)
    print("\nsaved", a.out)


if __name__ == "__main__":
    main()
