"""Stateless inference worker: consumes flows from the bus, scores them with the (ONNX or
PyTorch) engine, runs the shared-state pipeline, and enforces via the shared rule table.

Run many of these behind one Redis; partition-by-source keeps each source's flows on one
worker so the graph model and per-source counters stay consistent.

  NGFW_STATE=redis NGFW_BUS=redis python -m ngfw.serving.worker
"""
from __future__ import annotations

import argparse
import logging
import os
import sys

import pandas as pd

from ..data.schema import SEQ_CHANNELS, SEQ_LEN
from ..firewall.pipeline import NGFW
from ..mlops.metrics import configure_logging
from ..models.engine import DetectionEngine
from ..soar.safety import Guardrails, SafetyController
from ..state.bus import make_bus
from ..state.store import make_store

log = logging.getLogger("ngfw.worker")


def build_ngfw(model_dir: str, use_onnx: bool) -> NGFW:
    store = make_store(os.getenv("NGFW_STATE", "redis"))
    safety = SafetyController(mode=os.getenv("NGFW_MODE", "assisted"), guardrails=Guardrails.from_env(), store=store,
                                  ml_trusted=os.getenv("NGFW_ML_ENFORCE", "0") == "1",
                                  ml_scope=os.getenv("NGFW_ML_ENFORCE_SCOPE", ""))
    if use_onnx and os.path.exists(os.path.join(model_dir, "onnx", "cnn.onnx")):
        from .onnx_engine import OnnxDetectionEngine
        engine = OnnxDetectionEngine(model_dir, use_gnn=os.getenv("WORKER_GNN", "0") == "1")
    else:
        engine = DetectionEngine.load(model_dir)
    policy = os.getenv("NGFW_POLICY", "config/policy.yaml")
    return NGFW(engine, policy, os.getenv("NGFW_AUDIT", "artifacts/audit.jsonl"),
                rl_path=os.path.join(model_dir, "rl_policy.pt"), backend=os.getenv("NGFW_BACKEND", "dryrun"),
                segmentation_mode=os.getenv("NGFW_SEGMENTATION", "monitor"), store=store, safety=safety, metrics=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default=os.getenv("NGFW_MODEL_DIR", "artifacts/model"))
    ap.add_argument("--onnx", action="store_true", default=os.getenv("WORKER_ONNX", "1") == "1")
    ap.add_argument("--batch", type=int, default=64)
    a = ap.parse_args()
    configure_logging(json_logs=os.getenv("JSON_LOGS", "1") == "1")
    n = build_ngfw(a.model, a.onnx)
    bus = make_bus(os.getenv("NGFW_BUS", "redis"))
    log.info("worker started", extra={"extra_fields": {"onnx": a.onnx, "state": os.getenv("NGFW_STATE"),
                                                       "bus": os.getenv("NGFW_BUS")}})

    import numpy as np

    def handle(flows: list[dict]) -> None:
        rows, seqs = [], []
        for f in flows:
            feats = f.get("features", {})
            rows.append({**feats, "flow_id": f.get("flow_id"), "src_ip": f["src_ip"], "dst_ip": f["dst_ip"],
                         "dst_port": f.get("dst_port", 0), "user": f.get("user", "-"),
                         "device": f.get("device", f["src_ip"]), "ts": f.get("ts", 0)})
            s = np.zeros((SEQ_LEN, SEQ_CHANNELS), dtype=np.float32)
            ps = f.get("packet_sizes")
            if ps:
                k = min(SEQ_LEN, len(ps))
                s[:k, 0] = np.array(ps[:k]) / 1500.0
                if f.get("packet_iats_ms"):
                    s[:k, 1] = np.log1p(np.array(f["packet_iats_ms"][:k])) / 10.0
            seqs.append(s)
        n.process(pd.DataFrame(rows), np.stack(seqs))
        n.housekeeping()

    try:
        bus.consume(handle, batch=a.batch)
    except KeyboardInterrupt:
        log.info("worker stopping")
        sys.exit(0)


if __name__ == "__main__":
    main()
