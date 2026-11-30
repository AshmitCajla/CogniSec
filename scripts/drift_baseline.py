"""Create drift_baseline.json from a model's own training split.

For the bundled synthetic model the split is rebuilt from the seed and size used for training.
Models trained with scripts.train get their baseline automatically.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ngfw.data.preprocess import Preprocessor, make_splits  # noqa: E402
from ngfw.data.synthetic import TrafficGenerator  # noqa: E402
from ngfw.mlops.drift import DriftBaseline  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--model", default="artifacts/model")
    ap.add_argument("--seed", type=int, default=7, help="the training seed (scripts.train default: 7)")
    a = ap.parse_args()
    with open(os.path.join(a.model, "training_report.json")) as f:
        info = json.load(f)["dataset"]
    if info["name"] != "synthetic":
        raise SystemExit("only synthetic training data can be rebuilt; retrain to create a baseline")
    df, seqs = TrafficGenerator(seed=a.seed).dataset(info["flows"])
    pre = Preprocessor()
    sp = make_splits(df, seqs, pre, seed=a.seed)
    # Prove this is the training data: its scaler must equal the one shipped with the model.
    shipped = Preprocessor.load(os.path.join(a.model, "preprocessor.joblib"))
    gap = float(np.abs(pre.scaler.mean_ - shipped.scaler.mean_).max())
    print(f"rebuilt {len(sp.df_tr)} training flows; largest scaler difference from the model: {gap:.2e}")
    if gap > 1e-6:
        raise SystemExit("this is not the data the model was trained on; baseline not written")
    DriftBaseline.fit(sp.df_tr).save(os.path.join(a.model, "drift_baseline.json"))
    print("wrote drift_baseline.json")


if __name__ == "__main__":
    main()
