"""Train the full detection ensemble.

Examples
--------
  python -m scripts.train                                   # synthetic data, all members
  python -m scripts.train --flows 60000 --epochs 15
  python -m scripts.train --dataset cicids --path data/CIC-IDS2017/ --members mlp_free  # see README
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402

from ngfw.data.preprocess import Preprocessor, balance, make_splits  # noqa: E402
from ngfw.data.synthetic import TrafficGenerator  # noqa: E402
from ngfw.eval import evaluate_engine  # noqa: E402
from ngfw.models.engine import ALL_MEMBERS, DetectionEngine  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", choices=["synthetic", "cicids", "unsw"], default="synthetic")
    ap.add_argument("--path", help="CSV file or folder for cicids/unsw")
    ap.add_argument("--flows", type=int, default=30000)
    ap.add_argument("--epochs", type=int, default=10)
    ap.add_argument("--members", default=",".join(ALL_MEMBERS))
    ap.add_argument("--no-balance", action="store_true")
    ap.add_argument("--out", default="artifacts/model")
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")

    t0 = time.time()
    if a.dataset == "synthetic":
        df, seqs = TrafficGenerator(seed=a.seed).dataset(a.flows)
    elif a.dataset == "cicids":
        from ngfw.data.loaders import load_cicids
        df, seqs = load_cicids(a.path, limit=a.flows, seed=a.seed)
    else:
        from ngfw.data.loaders import load_unsw
        df, seqs = load_unsw(a.path, limit=a.flows, seed=a.seed)
    logging.info("loaded %d flows in %.1fs", len(df), time.time() - t0)

    pre = Preprocessor()
    sp = make_splits(df, seqs, pre, seed=a.seed)
    if not a.no_balance:
        before = np.bincount(sp.y_tr)
        # the GNN needs real endpoints, so it trains on the original (class-weighted) split
        sp.gnn_train = (sp.X_tr, sp.y_tr, sp.df_tr)
        sp.S_tr_raw = sp.S_tr
        sp.X_tr, sp.S_tr, sp.y_tr = balance(sp.X_tr, sp.S_tr, sp.y_tr, seed=a.seed)
        logging.info("SMOTE-Tomek: %s -> %s", before.tolist(), np.bincount(sp.y_tr).tolist())

    members = [m.strip() for m in a.members.split(",") if m.strip()]
    eng = DetectionEngine.train(sp, pre, members=members, epochs=a.epochs, seed=a.seed)
    report = evaluate_engine(eng, sp.X_te, sp.S_te, sp.y_te, sp.df_te)
    eng.metrics["test"] = report
    eng.metrics["dataset"] = {"name": a.dataset, "flows": len(df), "train": len(sp.y_tr), "val": len(sp.y_va),
                              "test": len(sp.y_te)}
    eng.save(a.out)
    from ngfw.mlops.drift import DriftBaseline
    DriftBaseline.fit(sp.df_tr).save(os.path.join(a.out, "drift_baseline.json"))
    print(json.dumps({k: report[k] for k in ("accuracy", "macro_f1", "false_positive_rate", "detection_rate",
                                              "latency_ms_per_flow")}, indent=2))
    print("per-member accuracy:", json.dumps(report["member_accuracy"], indent=2))
    print(f"saved to {a.out} in {time.time() - t0:.0f}s")


if __name__ == "__main__":
    main()
