"""Benchmark harness for a frozen CogniSecure-Synth dataset release.

Loads the released splits and reports standard NIDS metrics, so the dataset can be used as a
reproducible benchmark by anyone (not just this project). Two modes:

  # score the project's trained ensemble on the test split
  python -m scripts.dataset_benchmark --dataset dataset/cognisecure-synth-v1.0 --model artifacts/model

  # train+evaluate a simple, dependency-light baseline (random forest on tabular features)
  python -m scripts.dataset_benchmark --dataset dataset/cognisecure-synth-v1.0 --baseline

Reports: accuracy, macro-F1, per-class precision/recall/F1, false-positive rate (benign flagged
as attack), detection rate (attack caught). Verifies file checksums first. Writes a JSON report.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _verify_checksums(ds: str) -> bool:
    sums = os.path.join(ds, "SHA256SUMS")
    if not os.path.exists(sums):
        print("  (no SHA256SUMS; skipping integrity check)")
        return True
    ok = True
    for line in open(sums):
        line = line.strip()
        if not line:
            continue
        digest, fn = line.split("  ", 1)
        p = os.path.join(ds, fn)
        if not os.path.exists(p):
            print(f"  MISSING {fn}")
            ok = False
            continue
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        if h.hexdigest() != digest:
            print(f"  CHECKSUM MISMATCH {fn}")
            ok = False
    print("  integrity:", "OK" if ok else "FAILED")
    return ok


def _load_split(ds: str, name: str):
    df = pd.read_parquet(os.path.join(ds, f"{name}.parquet"))
    seq = np.load(os.path.join(ds, f"{name}_seq.npz"), allow_pickle=True)["seq"]
    return df, seq


def _metrics(y_true, y_pred, benign="BENIGN") -> dict:
    from sklearn.metrics import accuracy_score, classification_report, f1_score
    rep = classification_report(y_true, y_pred, output_dict=True, zero_division=0)
    y_true = np.asarray(y_true)
    y_pred = np.asarray(y_pred)
    benign_mask = y_true == benign
    attack_mask = ~benign_mask
    fp = int(((y_pred != benign) & benign_mask).sum())
    fpr = fp / max(1, int(benign_mask.sum()))
    det = int(((y_pred != benign) & attack_mask).sum()) / max(1, int(attack_mask.sum()))
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "false_positive_rate": round(float(fpr), 4),
        "detection_rate": round(float(det), 4),
        "per_class": {k: {m: round(float(v[m]), 4) for m in ("precision", "recall", "f1-score")}
                      for k, v in rep.items() if isinstance(v, dict) and k not in ("macro avg", "weighted avg")},
    }


def _baseline(ds: str) -> dict:
    """A simple, honest baseline: random forest on the tabular features only (no sequences)."""
    from sklearn.ensemble import RandomForestClassifier

    from ngfw.data.schema import TABULAR_FEATURES
    tr, _ = _load_split(ds, "train")
    te, _ = _load_split(ds, "test")
    feats = [c for c in TABULAR_FEATURES if c in tr.columns]
    clf = RandomForestClassifier(n_estimators=120, n_jobs=-1, random_state=0, class_weight="balanced_subsample")
    clf.fit(tr[feats].fillna(0.0), tr["label"])
    pred = clf.predict(te[feats].fillna(0.0))
    m = _metrics(te["label"].to_numpy(), pred)
    m["model"] = "RandomForest(tabular-only) baseline"
    return m


def _ensemble(ds: str, model_dir: str) -> dict:
    from ngfw.models.engine import DetectionEngine
    eng = DetectionEngine.load(model_dir)
    te, seq = _load_split(ds, "test")
    dets = eng.predict(te, seq)                  # list[Detection]; .label may be ANOMALY (non-benign)
    pred = np.asarray([d.label for d in dets])
    m = _metrics(te["label"].to_numpy(), pred)
    m["model"] = f"CogniSecure ensemble ({model_dir})"
    return m


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dataset", required=True, help="path to a cognisecure-synth-vX folder")
    ap.add_argument("--model", default=os.path.join(ROOT, "artifacts", "model"))
    ap.add_argument("--baseline", action="store_true", help="train+score a RandomForest baseline instead")
    ap.add_argument("--out", default=os.path.join(ROOT, "artifacts", "dataset_benchmark.json"))
    a = ap.parse_args()

    meta = json.load(open(os.path.join(a.dataset, "metadata.json")))
    print(f"Benchmarking {meta['name']} v{meta['version']} — {a.dataset}")
    _verify_checksums(a.dataset)

    if a.baseline or not os.path.exists(os.path.join(a.model, "ensemble.joblib")):
        if not a.baseline:
            print(f"  no ensemble at {a.model} — falling back to RandomForest baseline")
        result = _baseline(a.dataset)
    else:
        try:
            result = _ensemble(a.dataset, a.model)
        except Exception as e:
            print(f"  ensemble scoring failed ({e}); using RandomForest baseline")
            result = _baseline(a.dataset)

    print(f"\n  model:          {result['model']}")
    print(f"  accuracy:       {result['accuracy']}")
    print(f"  macro F1:       {result['macro_f1']}")
    print(f"  FPR (benign):   {result['false_positive_rate']}")
    print(f"  detection rate: {result['detection_rate']}")
    report = {"dataset": meta["name"], "version": meta["version"], "result": result}
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    json.dump(report, open(a.out, "w"), indent=2)
    print(f"\n-> {a.out}")


if __name__ == "__main__":
    main()
