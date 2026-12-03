"""Public-benchmark results for the proposal's ML objective (docs/PROPOSAL_ML_RESULTS.md).

    python -m scripts.proposal_ml_benchmarks --dataset unsw --data DIR --out artifacts/experiments/proposal-ml/unsw-nb15
    python -m scripts.proposal_ml_benchmarks --dataset cic --data DIR --out artifacts/experiments/proposal-ml/cic-ids2017

These are results on each dataset's own published CSV features. They are separate from the shipped
gateway model, which uses CogniSecure's own flow features (flow-v2.0) and is not changed here.

Plan, fixed before any test row was scored:
* Split. UNSW-NB15: the official training and testing sets (175,341 and 82,332 records; the distributed
  file names are the other way round, so files are identified by record count and SHA-256).
  CIC-IDS2017 publishes no split. Each day file is cut, in file order, into consecutive blocks of 5,000
  rows, and blocks with index % 10 in {3, 6, 9} are the test set (30%). Neighbouring flows stay together,
  which a random row split would not do.
* Training rows: at most 60,000 per class (seed 0). 20% of them, stratified (seed 0), are validation:
  half (val-A) picks each network's best epoch, the other half (val-B) fits the learned aggregation layer
  and the secondary alert threshold. Nothing is chosen on the test set.
* Decision: the class with the highest probability. "Attack" = any class except normal traffic.
  Secondary operating point: alert if P(attack) is above a threshold set on val-B at 1% FPR.
* Models: CNN, LSTM, Transformer, GNN, autoencoder, the learned aggregation of the five, and the
  project's gradient-boosting configuration, all on the same training rows.
* Leakage checks: duplicates within and across splits, identical features with different labels, results
  without test rows also seen in training, the strongest single feature (chosen on validation), and
  for UNSW-NB15 the result without the TTL features that the literature flags as a shortcut.
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import platform
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import torch  # noqa: E402
from sklearn.ensemble import HistGradientBoostingClassifier  # noqa: E402
from sklearn.metrics import (accuracy_score, f1_score, precision_recall_fscore_support,  # noqa: E402
                             roc_auc_score)
from sklearn.model_selection import train_test_split  # noqa: E402
from sklearn.preprocessing import StandardScaler  # noqa: E402

import scripts.proposal_ml_nets as nets  # noqa: E402

CAP_PER_CLASS = 60_000
VAL_SHARE = 0.2
ALERT_FPR = 0.01
EPOCHS = {"cnn": 12, "lstm": 8, "transformer": 8, "gnn": 15}
GNN_BANK = 40_000
UNSW_TTL = ["sttl", "dttl", "ct_state_ttl"]


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------- loading
def load_unsw(d: str):
    files = sorted(glob.glob(os.path.join(d, "UNSW_NB15_t*-set.csv")))
    frames = {f: pd.read_csv(f) for f in files}
    by_size = sorted(frames, key=lambda f: len(frames[f]))
    test_f, train_f = by_size[0], by_size[1]
    assert len(frames[train_f]) == 175_341 and len(frames[test_f]) == 82_332, "unexpected UNSW-NB15 files"
    prov = {"train_file": os.path.basename(train_f), "train_sha256": sha256(train_f), "train_rows": len(frames[train_f]),
            "test_file": os.path.basename(test_f), "test_sha256": sha256(test_f), "test_rows": len(frames[test_f]),
            "note": "official training set = 175,341 records, testing set = 82,332; the distributed names are swapped"}
    out = []
    for f in (train_f, test_f):
        df = frames[f]
        y = df["attack_cat"].astype(str).str.strip().replace({"Backdoors": "Backdoor"})
        out.append((df.drop(columns=["id", "attack_cat", "label"]), y.values))
    return out[0], out[1], "Normal", ["proto", "service", "state"], prov


def load_cic(d: str):
    files = sorted(glob.glob(os.path.join(d, "**", "*.pcap_ISCX.csv"), recursive=True))
    assert len(files) == 8, files
    tr, te, prov = [], [], {"files": {}, "split": "blocks of 5,000 consecutive rows per file; index % 10 in {3,6,9} -> test"}
    for f in files:
        df = pd.read_csv(f, low_memory=False)
        df.columns = [c.strip() for c in df.columns]
        block = np.arange(len(df)) // 5000
        is_test = np.isin(block % 10, [3, 6, 9])
        prov["files"][os.path.basename(f)] = {"sha256": sha256(f), "rows": len(df), "test_rows": int(is_test.sum())}
        df["Label"] = df["Label"].astype(str).str.replace("�", "-", regex=False).str.replace("�", "-").str.strip()
        tr.append(df[~is_test])
        te.append(df[is_test])
    tr, te = pd.concat(tr, ignore_index=True), pd.concat(te, ignore_index=True)
    return ((tr.drop(columns=["Label"]), tr["Label"].values), (te.drop(columns=["Label"]), te["Label"].values),
            "BENIGN", [], prov)


# ---------------------------------------------------------------- features
class Encoder:
    """Numeric columns as they are (inf -> NaN -> -1) plus one-hot categoricals (top 12 training values)."""

    def __init__(self, cat: list[str]):
        self.cat, self.levels = cat, {}

    def fit(self, df: pd.DataFrame) -> "Encoder":
        for c in self.cat:
            self.levels[c] = df[c].astype(str).value_counts().index[:12].tolist()
        self.num = [c for c in df.columns if c not in self.cat]
        return self

    def raw(self, df: pd.DataFrame) -> np.ndarray:
        X = df[self.num].apply(pd.to_numeric, errors="coerce").to_numpy(np.float64)
        X[~np.isfinite(X)] = -1
        cols = [X]
        for c in self.cat:
            v = df[c].astype(str).to_numpy()
            cols.append(np.stack([v == lv for lv in self.levels[c]] + [~np.isin(v, self.levels[c])], 1))
        return np.concatenate(cols, 1).astype(np.float64)

    @property
    def names(self) -> list[str]:
        return self.num + [f"{c}={lv}" for c in self.cat for lv in [*self.levels[c], "other"]]


def deep_view(X: np.ndarray) -> np.ndarray:
    return np.sign(X) * np.log1p(np.abs(X))


# ---------------------------------------------------------------- metrics
def metrics(y: np.ndarray, pred: np.ndarray, p_attack: np.ndarray, classes: list[str], benign: int,
            thr: float | None = None, per_class: bool = False) -> dict:
    a, hit = y != benign, pred != benign
    tp, fp, fn, tn = int((a & hit).sum()), int((~a & hit).sum()), int((a & ~hit).sum()), int((~a & ~hit).sum())
    rec, fpr = tp / max(tp + fn, 1), fp / max(fp + tn, 1)
    out = {"rows": len(y), "accuracy_multiclass": float(accuracy_score(y, pred)),
           "macro_f1": float(f1_score(y, pred, average="macro", labels=np.unique(y), zero_division=0)),
           "accuracy_binary": (tp + tn) / len(y), "detection_rate": rec, "false_positive_rate": fpr,
           "precision_binary": tp / max(tp + fp, 1),
           "precision_at_1_in_1000": (rec * 1e-3 / (rec * 1e-3 + fpr * (1 - 1e-3))) if rec + fpr else 0.0,
           "roc_auc_binary": float(roc_auc_score(a, p_attack)) if a.any() and (~a).any() else None,
           "tp": tp, "fp": fp, "fn": fn, "tn": tn}
    if thr is not None:
        h = p_attack >= thr
        r2, f2 = float((h & a).sum() / max(a.sum(), 1)), float((h & ~a).sum() / max((~a).sum(), 1))
        out["at_validation_threshold"] = {"threshold": thr, "detection_rate": r2, "false_positive_rate": f2,
                                          "accuracy_binary": float(((h & a) | (~h & ~a)).mean()),
                                          "precision_at_1_in_1000": (r2 * 1e-3 / (r2 * 1e-3 + f2 * (1 - 1e-3)))
                                          if r2 + f2 else 0.0}
    if per_class:
        labels = np.arange(len(classes))
        p, r, f, n = precision_recall_fscore_support(y, pred, labels=labels, zero_division=0)
        out["per_class"] = {classes[k]: {"recall": float(r[k]), "precision": float(p[k]), "f1": float(f[k]),
                                         "test_rows": int(n[k])} for k in labels if n[k] or (pred == k).any()}
    return out


def threshold_at(benign_scores: np.ndarray, fpr: float) -> float:
    allowed = int(np.floor(fpr * len(benign_scores)))
    s = np.sort(benign_scores)[::-1]
    return float(np.nextafter(s[allowed], np.inf)) if allowed < len(s) else float(s.min())


def row_keys(X: np.ndarray) -> np.ndarray:
    Xc = np.ascontiguousarray(X.astype(np.float64))
    return np.array([hashlib.blake2b(r.tobytes(), digest_size=12).hexdigest() for r in Xc])


def leakage(Xtr, ytr, Xte, yte, classes) -> tuple[dict, np.ndarray]:
    ktr, kte = row_keys(Xtr), row_keys(Xte)
    tr_df = pd.DataFrame({"k": ktr, "y": ytr})
    labels_of = tr_df.groupby("k")["y"].agg(lambda s: frozenset(s.tolist()))
    conflict_keys = set(labels_of[labels_of.map(len) > 1].index)
    te_df = pd.DataFrame({"k": kte, "y": yte})
    te_lab = te_df.groupby("k")["y"].agg(lambda s: frozenset(s.tolist()))
    seen = np.isin(kte, ktr)
    same_label = np.array([k in labels_of.index and y in labels_of[k] for k, y in zip(kte, yte)])
    per_class = {classes[c]: {"test_rows": int((yte == c).sum()), "also_in_train": int(((yte == c) & seen).sum())}
                 for c in np.unique(yte)}
    return {
        "train_rows": len(ktr), "train_duplicate_rows": int(len(ktr) - len(set(ktr))),
        "train_feature_vectors_with_more_than_one_label": len(conflict_keys),
        "train_rows_with_conflicting_labels": int(np.isin(ktr, list(conflict_keys)).sum()),
        "test_rows": len(kte), "test_duplicate_rows": int(len(kte) - len(set(kte))),
        "test_feature_vectors_with_more_than_one_label": int((te_lab.map(len) > 1).sum()),
        "test_rows_also_in_train": int(seen.sum()),
        "test_rows_also_in_train_with_a_different_label": int((seen & ~same_label).sum()),
        "by_class": per_class}, seen


# ---------------------------------------------------------------- one run
def gbm(seed: int) -> HistGradientBoostingClassifier:
    return HistGradientBoostingClassifier(max_iter=200, learning_rate=0.08, max_leaf_nodes=31, min_samples_leaf=20,
                                          l2_regularization=1.0, early_stopping=False, random_state=seed)


def sqrt_weights(y: np.ndarray) -> np.ndarray:
    n = np.bincount(y)
    return (len(y) / (np.count_nonzero(n) * np.maximum(n, 1)[y])) ** 0.5


def full_proba(m, X, c: int) -> np.ndarray:
    P = np.zeros((len(X), c))
    P[:, m.classes_] = m.predict_proba(X)
    return P


def run_seed(seed, R, classes, benign, log) -> dict:
    """Train every model with one seed. R holds raw/deep matrices for fit, valA, valB and test."""
    C, out, timing = len(classes), {}, {}
    nets.set_seed(seed)
    # gradient boosting (the project's configuration)
    t = time.time()
    m = gbm(seed).fit(R["fit"]["raw"], R["fit"]["y"], sample_weight=sqrt_weights(R["fit"]["y"]))
    timing["gradient_boosting"] = round(time.time() - t, 1)
    out["gradient_boosting"] = {k: full_proba(m, R[k]["raw"], C) for k in ("valB", "test")}
    log(f"  seed {seed} gradient boosting {timing['gradient_boosting']}s")
    # the four supervised networks
    n = R["fit"]["deep"].shape[1]
    for name, cls in (("cnn", nets.TabCNN), ("lstm", nets.TabLSTM), ("transformer", nets.TabTransformer)):
        nets.set_seed(seed)
        net = cls(n, C)
        timing[name] = nets.fit_net(net, R["fit"]["deep"], R["fit"]["y"], R["valA"]["deep"], R["valA"]["y"], C,
                                    EPOCHS[name], name=f"{name} s{seed}", log=log)
        out[name] = {k: nets.proba(net, R[k]["deep"]) for k in ("valB", "test")}
    nets.set_seed(seed)
    net = nets.SIGNGraph(n, C)
    timing["gnn"] = nets.fit_net(net, R["fit"]["graph"], R["fit"]["y"], R["valA"]["graph"], R["valA"]["y"], C,
                                 EPOCHS["gnn"], name=f"gnn s{seed}", log=log)
    out["gnn"] = {k: nets.proba(net, R[k]["graph"]) for k in ("valB", "test")}
    # autoencoder on normal training rows
    t = time.time()
    ae, p99 = nets.fit_ae(R["fit"]["deep"][R["fit"]["y"] == benign], seed=seed)
    timing["autoencoder"] = round(time.time() - t, 1)
    ae_ratio = {k: nets.ae_score(ae, R[k]["deep"]) / (p99 + 1e-9) for k in ("valB", "test")}
    for k in ("valB", "test"):
        P = np.zeros((len(ae_ratio[k]), C))
        P[:, benign] = 1 / (1 + ae_ratio[k])
        out.setdefault("autoencoder", {})[k] = P
    # learned aggregation layer, fitted on val-B only
    agg = nets.fit_aggregator(nets.stack_inputs({m_: out[m_]["valB"] for m_ in ("cnn", "lstm", "transformer", "gnn")},
                                                ae_ratio["valB"]), R["valB"]["y"], seed)
    out["ensemble"] = {k: full_proba(agg, nets.stack_inputs({m_: out[m_][k] for m_ in ("cnn", "lstm", "transformer", "gnn")},
                                                             ae_ratio[k]), C) for k in ("valB", "test")}
    out["_ae_ratio"] = ae_ratio
    out["_timing"] = timing
    return out


def evaluate(out, R, classes, benign, seen) -> dict:
    res = {}
    yv, yt = R["valB"]["y"], R["test"]["y"]
    for name in ("ensemble", "gradient_boosting", "cnn", "lstm", "transformer", "gnn", "autoencoder"):
        Pv, Pt = out[name]["valB"], out[name]["test"]
        sv, st = 1 - Pv[:, benign], 1 - Pt[:, benign]
        thr = threshold_at(sv[yv == benign], ALERT_FPR)
        if name == "autoencoder":   # an anomaly score only: it cannot name a class, so it gets only a threshold
            pred = np.where(st >= thr, -1, benign)
            a = yt != benign
            r, f = float((pred != benign)[a].mean()), float((pred != benign)[~a].mean())
            res[name] = {"note": "anomaly score only; alert threshold set on val-B at 1% FPR",
                         "detection_rate": r, "false_positive_rate": f,
                         "accuracy_binary": float(((pred != benign) == a).mean()),
                         "precision_at_1_in_1000": r * 1e-3 / (r * 1e-3 + f * (1 - 1e-3)) if r + f else 0.0,
                         "roc_auc_binary": float(roc_auc_score(a, st))}
            continue
        detail = name in ("ensemble", "gradient_boosting")
        res[name] = metrics(yt, Pt.argmax(1), st, classes, benign, thr, per_class=detail)
        if detail:
            keep = ~seen
            res[name]["without_test_rows_seen_in_training"] = metrics(yt[keep], Pt.argmax(1)[keep], st[keep],
                                                                      classes, benign)
            res[name]["validation_B"] = {k: v for k, v in metrics(yv, Pv.argmax(1), sv, classes, benign).items()
                                         if k in ("accuracy_multiclass", "false_positive_rate", "detection_rate")}
    return res


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", choices=["unsw", "cic"], required=True)
    ap.add_argument("--data", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--seeds", type=int, nargs="+", default=[0])
    ap.add_argument("--resume", action="store_true",
                    help="reuse the model results in partial.json (same data, split and seeds) and run only what is missing")
    a = ap.parse_args()
    if os.path.exists(os.path.join(a.out, "results.json")):
        sys.exit(f"{a.out}/results.json exists: results are never overwritten")
    os.makedirs(a.out, exist_ok=True)
    logf = open(os.path.join(a.out, "log.txt"), "a")

    def log(msg):
        print(msg, flush=True)
        logf.write(msg + "\n")
        logf.flush()
    started = time.time()
    (dtr, ytr_s), (dte, yte_s), benign_name, cat, prov = (load_unsw if a.dataset == "unsw" else load_cic)(a.data)
    classes = sorted(set(ytr_s) | set(yte_s), key=lambda c: (c != benign_name, c))
    cid = {c: i for i, c in enumerate(classes)}
    ytr, yte = np.array([cid[c] for c in ytr_s]), np.array([cid[c] for c in yte_s])
    benign = cid[benign_name]
    enc = Encoder(cat).fit(dtr)
    Xtr, Xte = enc.raw(dtr), enc.raw(dte)
    log(f"{a.dataset}: train {Xtr.shape}, test {Xte.shape}, classes {classes}")

    leak, seen = leakage(Xtr, ytr, Xte, yte, classes)
    log("leakage " + json.dumps({k: v for k, v in leak.items() if k != "by_class"}))

    # cap, then split validation from training (seed 0, fixed for every model seed)
    rng = np.random.default_rng(0)
    keep = np.concatenate([rng.choice(np.flatnonzero(ytr == c), min(CAP_PER_CLASS, (ytr == c).sum()), replace=False)
                           for c in np.unique(ytr)])
    keep.sort()
    y_k = ytr[keep]
    strat = np.where(np.bincount(y_k)[y_k] >= 10, y_k, -1)
    fit_i, val_i = train_test_split(keep, test_size=VAL_SHARE, random_state=0, stratify=strat)
    yv = ytr[val_i]
    strat_v = np.where(np.bincount(yv, minlength=len(classes))[yv] >= 4, yv, -1)
    vA, vB = train_test_split(val_i, test_size=0.5, random_state=0, stratify=strat_v)
    sc = StandardScaler().fit(deep_view(Xtr[fit_i]))
    prev = None
    if a.resume:
        prev = json.load(open(os.path.join(a.out, "partial.json")))
        assert prev["leakage"] == leak and prev["seeds"] == a.seeds, "partial.json is from a different run"
        assert all(str(s) in prev["by_seed"] for s in a.seeds)
        log("resume: model results reused from partial.json; only the leakage probes run")

    def deep(X):
        return np.clip(sc.transform(deep_view(X)), -8, 8).astype(np.float32)
    R = {k: {"raw": Xtr[i], "deep": deep(Xtr[i]), "y": ytr[i]} for k, i in (("fit", fit_i), ("valA", vA), ("valB", vB))}
    R["test"] = {"raw": Xte, "deep": deep(Xte), "y": yte}
    bank_i = np.sort(np.random.default_rng(0).choice(len(fit_i), min(GNN_BANK, len(fit_i)), replace=False))
    graph = nets.KNNGraph(R["fit"]["deep"][bank_i], k=10)
    self_idx = np.full(len(fit_i), -1)
    self_idx[bank_i] = np.arange(len(bank_i))
    t = time.time()
    if prev is None:
        R["fit"]["graph"] = graph.features(R["fit"]["deep"], self_idx)
        for k in ("valA", "valB", "test"):
            R[k]["graph"] = graph.features(R[k]["deep"])
        log(f"kNN graph features in {time.time() - t:.0f}s")
    sizes = {k: {classes[c]: int((R[k]["y"] == c).sum()) for c in np.unique(R[k]["y"])} for k in R}

    res = {"dataset": a.dataset, "provenance": prov, "classes": classes, "features": enc.names,
           "plan": __doc__, "cap_per_class": CAP_PER_CLASS, "rows": sizes, "epochs": EPOCHS, "gnn_bank": len(bank_i),
           "leakage": leak, "seeds": a.seeds,
           "environment": {"python": platform.python_version(), "torch": torch.__version__,
                           "machine": platform.machine(), "cpus": os.cpu_count()}, "by_seed": {}}
    if prev is not None:
        assert prev["rows"] == sizes and prev["gnn_bank"] == len(bank_i)
        res["by_seed"] = prev["by_seed"]
    for seed in (a.seeds if prev is None else []):
        out = run_seed(seed, R, classes, benign, log)
        res["by_seed"][str(seed)] = {"results": evaluate(out, R, classes, benign, seen), "training": out["_timing"]}
        log(f"seed {seed}: " + json.dumps({m: round(v.get("accuracy_multiclass", v.get("accuracy_binary")), 4)
                                           for m, v in res["by_seed"][str(seed)]["results"].items()}))
        with open(os.path.join(a.out, "partial.json"), "w") as f:
            json.dump(res, f, indent=1, default=float)

    # leakage probes with gradient boosting, seed 0. Chosen on validation, reported on test.
    probes = {}
    yA = R["valA"]["y"]
    single = {}
    sub = np.random.default_rng(0).choice(len(R["fit"]["y"]), min(30_000, len(R["fit"]["y"])), replace=False)
    Xs, ys = R["fit"]["raw"][sub], R["fit"]["y"][sub]
    # boosting's own early stopping splits the sample by class; it cannot when a class has a single row
    counts = np.bincount(ys)
    es = "auto" if counts[counts > 0].min() >= 2 else False
    for j, name in enumerate(enc.names):
        if np.unique(Xs[:, j]).size < 2:
            continue
        m = HistGradientBoostingClassifier(max_iter=30, early_stopping=es, random_state=0).fit(Xs[:, [j]], ys)
        single[name] = float(accuracy_score(yA, m.predict(R["valA"]["raw"][:, [j]])))
    best = max(single, key=single.get)
    j = enc.names.index(best)
    m = HistGradientBoostingClassifier(max_iter=30, early_stopping=es, random_state=0).fit(Xs[:, [j]], ys)
    P = full_proba(m, R["test"]["raw"][:, [j]], len(classes))
    probes["strongest_single_feature"] = {
        "feature": best, "chosen_on": "val-A multiclass accuracy (30 boosting rounds on 30,000 training rows)",
        "early_stopping": es, "val_A_accuracy": single[best],
        "top_10_on_val_A": dict(sorted(single.items(), key=lambda kv: -kv[1])[:10]),
        "test": metrics(yte, P.argmax(1), 1 - P[:, benign], classes, benign)}
    if a.dataset == "unsw":
        cols = [i for i, n in enumerate(enc.names) if n not in UNSW_TTL]
        m = gbm(0).fit(R["fit"]["raw"][:, cols], R["fit"]["y"], sample_weight=sqrt_weights(R["fit"]["y"]))
        P = full_proba(m, R["test"]["raw"][:, cols], len(classes))
        probes["gradient_boosting_without_ttl_features"] = {"removed": UNSW_TTL,
                                                            "test": metrics(yte, P.argmax(1), 1 - P[:, benign], classes, benign)}
    res["leakage_probes"] = probes
    res["seconds"] = round(time.time() - started, 1)
    with open(os.path.join(a.out, "results.json"), "w") as f:
        json.dump(res, f, indent=1, default=float)
    os.remove(os.path.join(a.out, "partial.json"))
    log(f"saved {a.out}/results.json in {res['seconds']}s")


if __name__ == "__main__":
    main()
