"""Benchmark CogniSecure's detection engine on real public datasets.

Produces the numbers for the report's benchmark table:
  * CIC-IDS2017  - stratified split of the 8-day capture
  * UNSW-NB15    - the dataset's own official train/test split (the standard protocol)
  * Cross-dataset - train on CIC-IDS2017, test on CIC-IDS2018 (measures generalisation to
    traffic the model never saw, which is where most published IDS models collapse)
  * Baselines    - Random Forest and Logistic Regression on the same features, so the deep
    ensemble is compared against the classifiers the IDS literature actually uses.

Usage:
  python -m scripts.benchmark --dataset cicids2017 --path data/cicids2017 --cap 60000
  python -m scripts.benchmark --dataset unsw --train data/unsw/..._training-set_official.csv \
                              --test data/unsw/..._testing-set_official.csv
  python -m scripts.benchmark --dataset cross --path data/cicids2017 --path2 data/cicids2018 --cap 60000
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import classification_report, confusion_matrix, f1_score  # noqa: E402

from ngfw.data.loaders import load_cicids, load_unsw  # noqa: E402
from ngfw.data.preprocess import Preprocessor, balance, encode_labels, make_splits  # noqa: E402
from ngfw.data.schema import ATTACK_CLASSES  # noqa: E402
from ngfw.eval import evaluate_engine  # noqa: E402
from ngfw.models.engine import DetectionEngine  # noqa: E402

MEMBERS = ["cnn", "lstm", "transformer", "gnn", "ae"]


def _binary(y: np.ndarray, pred: np.ndarray) -> dict:
    atk_t, atk_p = y != 0, pred != 0
    tp = int((atk_t & atk_p).sum()); fp = int((~atk_t & atk_p).sum())
    fn = int((atk_t & ~atk_p).sum()); tn = int((~atk_t & ~atk_p).sum())
    return {
        "accuracy": round(float((pred == y).mean()), 4),
        "macro_f1": round(float(f1_score(y, pred, average="macro", labels=list(range(len(ATTACK_CLASSES))),
                                         zero_division=0)), 4),
        "detection_rate_recall": round(tp / (tp + fn), 4) if tp + fn else 0.0,
        "precision": round(tp / (tp + fp), 4) if tp + fp else 0.0,
        "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0,
    }


def baselines(Xtr, ytr, Xte, yte) -> dict:
    out = {}
    rf = RandomForestClassifier(n_estimators=120, n_jobs=-1, class_weight="balanced_subsample", random_state=0)
    rf.fit(Xtr, ytr)
    out["random_forest"] = _binary(yte, rf.predict(Xte))
    lr = LogisticRegression(max_iter=2000, class_weight="balanced", n_jobs=-1)
    lr.fit(Xtr, ytr)
    out["logistic_regression"] = _binary(yte, lr.predict(Xte))
    return out


def load(dataset: str, a) -> tuple:
    if dataset == "cicids2017" or dataset == "cicids2018":
        return load_cicids(a.path, per_class_cap=a.cap, seed=a.seed)
    if dataset == "unsw":
        tr, Str = load_unsw(a.train, seed=a.seed)
        te, Ste = load_unsw(a.test, seed=a.seed)
        return (tr, Str, te, Ste)
    raise ValueError(dataset)


def run_within(df, S, a) -> dict:
    """Train and test on a stratified split of one dataset."""
    pre = Preprocessor()
    sp = make_splits(df, S, pre, seed=a.seed)
    sp.gnn_train = (sp.X_tr, sp.y_tr, sp.df_tr)
    sp.S_tr_raw = sp.S_tr
    Xb, Sb, yb = balance(sp.X_tr, sp.S_tr, sp.y_tr, seed=a.seed)
    sp.X_tr, sp.S_tr, sp.y_tr = Xb, Sb, yb
    t0 = time.time()
    eng = DetectionEngine.train(sp, pre, members=MEMBERS, epochs=a.epochs, seed=a.seed)
    rep = evaluate_engine(eng, sp.X_te, sp.S_te, sp.y_te, sp.df_te)
    base = baselines(sp.X_tr, sp.y_tr, sp.X_te, sp.y_te)
    return {"n_flows": len(df), "class_counts": df["label"].value_counts().to_dict(),
            "ensemble": {k: rep[k] for k in ("accuracy", "macro_f1", "detection_rate", "false_positive_rate",
                                             "member_accuracy", "latency_ms_per_flow")},
            "per_class_f1": {c: round(rep["per_class"][c]["f1-score"], 4) for c in ATTACK_CLASSES
                             if c in rep["per_class"]},
            "baselines": base, "train_seconds": round(time.time() - t0, 1)}


def run_official(tr, Str, te, Ste, a) -> dict:
    """UNSW-NB15 official train/test split protocol."""
    cap = getattr(a, "train_cap", 0)
    if cap and len(tr) > cap:  # subsample training rows before balancing (test set untouched)
        idx = np.random.RandomState(a.seed).choice(len(tr), cap, replace=False)
        tr, Str = tr.iloc[idx].reset_index(drop=True), Str[idx]
    pre = Preprocessor()
    pre.fit(tr)
    Xtr, Xte = pre.transform(tr), pre.transform(te)
    ytr, yte = encode_labels(tr["label"]), encode_labels(te["label"])
    # a small validation slice carved from train for the meta-learner
    from sklearn.model_selection import train_test_split
    itr, iva = train_test_split(np.arange(len(tr)), test_size=0.15, random_state=a.seed, stratify=ytr)
    from ngfw.data.preprocess import Splits
    sp = Splits(Xtr[itr], Str[itr], ytr[itr], Xtr[iva], Str[iva], ytr[iva], Xte, Ste, yte,
                tr.iloc[itr].reset_index(drop=True), tr.iloc[iva].reset_index(drop=True), te)
    Xb, Sb, yb = balance(sp.X_tr, sp.S_tr, sp.y_tr, seed=a.seed)
    sp.gnn_train = (sp.X_tr, sp.y_tr, sp.df_tr); sp.S_tr_raw = sp.S_tr
    sp.X_tr, sp.S_tr, sp.y_tr = Xb, Sb, yb
    t0 = time.time()
    eng = DetectionEngine.train(sp, pre, members=MEMBERS, epochs=a.epochs, seed=a.seed)
    rep = evaluate_engine(eng, Xte, Ste, yte, te)
    base = baselines(sp.X_tr, sp.y_tr, Xte, yte)
    return {"protocol": "official train/test split", "n_train": len(tr), "n_test": len(te),
            "ensemble": {k: rep[k] for k in ("accuracy", "macro_f1", "detection_rate", "false_positive_rate",
                                             "member_accuracy")},
            "per_class_f1": {c: round(rep["per_class"][c]["f1-score"], 4) for c in ATTACK_CLASSES
                             if c in rep["per_class"]},
            "baselines": base, "train_seconds": round(time.time() - t0, 1)}


def run_cross(a) -> dict:
    """Train on CIC-IDS2017, evaluate on CIC-IDS2018 (unseen network, unseen year)."""
    tr, Str = load_cicids(a.path, per_class_cap=a.cap, seed=a.seed)
    te, Ste = load_cicids(a.path2, per_class_cap=a.cap, seed=a.seed)
    pre = Preprocessor(); pre.fit(tr)
    ytr, yte = encode_labels(tr["label"]), encode_labels(te["label"])
    from sklearn.model_selection import train_test_split
    from ngfw.data.preprocess import Splits
    itr, iva = train_test_split(np.arange(len(tr)), test_size=0.15, random_state=a.seed, stratify=ytr)
    Xtr = pre.transform(tr)
    sp = Splits(Xtr[itr], Str[itr], ytr[itr], Xtr[iva], Str[iva], ytr[iva], pre.transform(te), Ste, yte,
                tr.iloc[itr].reset_index(drop=True), tr.iloc[iva].reset_index(drop=True), te)
    Xb, Sb, yb = balance(sp.X_tr, sp.S_tr, sp.y_tr, seed=a.seed)
    sp.gnn_train = (sp.X_tr, sp.y_tr, sp.df_tr); sp.S_tr_raw = sp.S_tr
    sp.X_tr, sp.S_tr, sp.y_tr = Xb, Sb, yb
    eng = DetectionEngine.train(sp, pre, members=MEMBERS, epochs=a.epochs, seed=a.seed)
    rep = evaluate_engine(eng, sp.X_te, sp.S_te, sp.y_te, te)
    base = baselines(sp.X_tr, sp.y_tr, sp.X_te, sp.y_te)
    # in cross-dataset the useful headline is benign-vs-attack, since class taxonomies differ
    P = eng.predict_proba_matrix(sp.X_te, sp.S_te, te["src_ip"].astype(str).values, te["dst_ip"].astype(str).values)
    pred = P.argmax(1); pred[(pred != 0) & ((1 - P[:, 0]) < eng.threshold)] = 0
    return {"train": "CIC-IDS2017", "test": "CIC-IDS2018", "n_train": len(tr), "n_test": len(te),
            "ensemble_binary": _binary(yte, pred), "baselines": base}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True, choices=["cicids2017", "cicids2018", "unsw", "cross"])
    ap.add_argument("--path"); ap.add_argument("--path2")
    ap.add_argument("--train"); ap.add_argument("--test")
    ap.add_argument("--cap", type=int, default=60000, help="max flows per class (keeps runtime sane)")
    ap.add_argument("--train-cap", type=int, default=40000, help="subsample training rows before balancing")
    ap.add_argument("--epochs", type=int, default=8)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", default="artifacts/benchmarks")
    a = ap.parse_args()
    import logging
    logging.basicConfig(level=logging.WARNING)

    if a.dataset == "cross":
        res = run_cross(a)
    elif a.dataset == "unsw":
        res = run_official(*load("unsw", a), a)
    else:
        res = run_within(*load(a.dataset, a), a)
    os.makedirs(a.out, exist_ok=True)
    p = os.path.join(a.out, f"{a.dataset}.json")
    json.dump(res, open(p, "w"), indent=2, default=float)
    print(json.dumps(res, indent=2, default=float))
    print(f"\nsaved to {p}")


if __name__ == "__main__":
    main()
