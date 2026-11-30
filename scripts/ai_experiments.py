"""Run the experiments in docs/EXPERIMENTAL_METHODOLOGY.md and save machine-readable results.

    python -m scripts.ai_experiments --data DATASET_DIR --out artifacts/experiments/NAME --model artifacts/flow_model

Model choice, calibration and the threshold use only the ``select`` and ``calibrate`` splits. The
test splits are scored afterwards and never used to choose anything.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import torch  # noqa: E402
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier  # noqa: E402
from sklearn.isotonic import IsotonicRegression  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import (average_precision_score, confusion_matrix,  # noqa: E402
                             precision_recall_fscore_support, roc_auc_score)
from sklearn.preprocessing import StandardScaler  # noqa: E402

from ngfw.data.capture_dataset import load  # noqa: E402
from ngfw.data.features import FEATURES, VERSION  # noqa: E402
from ngfw.data.schema import ATTACK_CLASSES, TABULAR_FEATURES  # noqa: E402
from ngfw.models.nets import CNNNet, LSTMNet, TabularMLP, TransformerNet  # noqa: E402
from ngfw.models.training import (gnn_predict, predict_proba, set_seed, train_autoencoder,  # noqa: E402
                                  train_classifier, train_gnn)

C = len(ATTACK_CLASSES)
SIMPLEST_FIRST = ["logistic_regression", "gradient_boosting", "random_forest", "mlp", "cnn", "lstm", "transformer",
                  "gnn", "ensemble"]
DETERMINISTIC = {"logistic_regression"}
PER_TOOL_CAP = 600
SELECT_FPR, ALERT_FPR = 0.01, 0.005


# ------------------------------------------------------------------ helpers
def take(d: dict, idx) -> dict:
    return {k: v[idx] for k, v in d.items()}


def cap_training(d: dict, seed: int = 0) -> dict:
    """Limit each tool in each session, so that floods do not dominate. Training only."""
    rng, keep = np.random.default_rng(seed), []
    group = np.char.add(np.char.add(d["capture"].astype(str), "/"), d["tool"].astype(str))
    for g in np.unique(group):
        idx = np.flatnonzero(group == g)
        is_attack = d["y"][idx[0]] != 0
        keep.append(rng.choice(idx, PER_TOOL_CAP, replace=False) if is_attack and len(idx) > PER_TOOL_CAP else idx)
    return take(d, np.sort(np.concatenate(keep)))


def weights(y: np.ndarray) -> np.ndarray:
    counts = np.bincount(y, minlength=C)
    return (len(y) / (np.count_nonzero(counts) * np.maximum(counts, 1)[y])) ** 0.5


def full(P: np.ndarray, classes) -> np.ndarray:
    out = np.zeros((len(P), C))
    out[:, np.asarray(classes, int)] = P
    return out


def threshold_at(benign: np.ndarray, fpr: float) -> float:
    """The lowest threshold for which the share of benign scores >= it is at most ``fpr``."""
    allowed = int(np.floor(fpr * len(benign)))
    cut = np.sort(benign)[::-1][allowed] if allowed < len(benign) else benign.min()
    return float(np.nextafter(cut, np.inf))


def tool_recall(score, d, t) -> dict:
    return {str(k): float((score[d["tool"] == k] >= t).mean()) for k in np.unique(d["tool"][d["y"] != 0])}


# ------------------------------------------------------------------ models: name -> (proba function)
def fit(name: str, tr: dict, va: dict, seed: int, cols=None, parts=None):
    """Train one model. Returns ``proba(split) -> (n, classes)`` and the fitted object."""
    set_seed(seed)
    cols = np.arange(len(FEATURES)) if cols is None else np.asarray(cols)
    Xtr, ytr, w = tr["X"][:, cols], tr["y"], weights(tr["y"])
    if name == "gradient_boosting":
        m = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.08, max_leaf_nodes=31, min_samples_leaf=20,
                                           l2_regularization=1.0, early_stopping=False, random_state=seed)
        m.fit(Xtr, ytr, sample_weight=w)
        return (lambda d: full(m.predict_proba(d["X"][:, cols]), m.classes_)), m
    if name == "random_forest":
        m = RandomForestClassifier(200, min_samples_leaf=2, n_jobs=-1, random_state=seed)
        m.fit(Xtr, ytr, sample_weight=w)
        return (lambda d: full(m.predict_proba(d["X"][:, cols]), m.classes_)), m

    sc = StandardScaler().fit(Xtr)

    def scaled(d):
        return np.clip(sc.transform(d["X"][:, cols]), -8, 8).astype(np.float32)
    Z, Zv, n = scaled(tr), scaled(va), len(cols)
    if name == "logistic_regression":
        m = LogisticRegression(max_iter=3000, C=1.0).fit(Z, ytr, sample_weight=w)
        return (lambda d: full(m.predict_proba(scaled(d)), m.classes_)), m
    if name == "mlp":
        m = TabularMLP(n, C)
        train_classifier(m, tr["S"], Z, ytr, C, va["S"], Zv, va["y"], epochs=12, tab_only=True, name=name)
        return (lambda d: predict_proba(m, d["S"], scaled(d), tab_only=True)), m
    if name in ("cnn", "lstm", "transformer"):
        m = {"cnn": CNNNet, "lstm": LSTMNet, "transformer": TransformerNet}[name](n, C)
        train_classifier(m, tr["S"], Z, ytr, C, va["S"], Zv, va["y"], epochs=8, name=name)
        return (lambda d: predict_proba(m, d["S"], scaled(d))), m
    if name == "gnn":
        m, _ = train_gnn(Z, tr["src"], tr["dst"], ytr, C, Zv, va["src"], va["dst"], va["y"], epochs=12, seed=seed)
        return (lambda d: gnn_predict(m, scaled(d), d["src"], d["dst"])), m
    if name == "autoencoder":
        m, stats = train_autoencoder(Z[ytr == 0], n)

        def ae(d):
            """An anomaly score only: it cannot name an attack."""
            e = m.score(torch.from_numpy(scaled(d))).numpy() / (stats["benign_p99"] + 1e-9)
            P = np.zeros((len(e), C))
            P[:, 1] = e / (1 + e)
            P[:, 0] = 1 - P[:, 1]
            return P
        return ae, m
    if name == "ensemble":
        fitted = parts
        meta = LogisticRegression(max_iter=3000).fit(stack(fitted, va), va["y"])
        return (lambda d: full(meta.predict_proba(stack(fitted, d)), meta.classes_)), meta
    raise ValueError(name)


def stack(parts: dict, d: dict) -> np.ndarray:
    return np.concatenate([np.log(np.clip(p(d) if k != "autoencoder" else p(d)[:, 1:2], 1e-6, 1))
                           for k, p in parts.items()], axis=1)


ENSEMBLE = ["cnn", "lstm", "transformer", "gnn", "autoencoder"]


def train_all(tr: dict, va: dict, seed: int, only=None) -> dict:
    out, secs = {}, {}
    for name in [*SIMPLEST_FIRST[:-1], "autoencoder"]:
        if only and name not in only:
            continue
        t = time.time()
        out[name] = fit(name, tr, va, seed)[0]
        secs[name] = round(time.time() - t, 1)
        print(f"  seed {seed} {name}: {secs[name]}s", flush=True)
    if not only or "ensemble" in only:
        out["ensemble"] = fit("ensemble", tr, va, seed, parts={k: out[k] for k in ENSEMBLE})[0]
        secs["ensemble"] = round(sum(secs[k] for k in ENSEMBLE), 1)
    return {"proba": out, "seconds": secs}


def selection_score(P: np.ndarray, d: dict) -> dict:
    s = 1 - P[:, 0]
    t = threshold_at(s[d["y"] == 0], SELECT_FPR)
    rec = tool_recall(s, d, t)
    return {"mean_tool_recall": float(np.mean(list(rec.values()))), "per_tool": rec,
            "fpr": float((s[d["y"] == 0] >= t).mean()),
            "pr_auc": float(average_precision_score(d["y"] != 0, s))}


# ------------------------------------------------------------------ evaluation
def ece(score, y, bins=10) -> float:
    idx = np.minimum((score * bins).astype(int), bins - 1)
    return float(sum((idx == b).mean() * abs(score[idx == b].mean() - y[idx == b].mean())
                     for b in range(bins) if (idx == b).any()))


def wilson(k: int, n: int, z: float = 1.96) -> list[float]:
    if not n:
        return [0.0, 1.0]
    p, d = k / n, 1 + z * z / n
    mid, half = (p + z * z / (2 * n)) / d, z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [float(max(0, mid - half)), float(min(1, mid + half))]


def binary(score, y, t) -> dict:
    a, hit = y != 0, score >= t
    tp, fp, fn, tn = int((a & hit).sum()), int((~a & hit).sum()), int((a & ~hit).sum()), int((~a & ~hit).sum())
    out = {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "accuracy": (tp + tn) / len(y),
           "false_positive_rate": fp / (fp + tn) if fp + tn else None}
    if tp + fn:
        r = tp / (tp + fn)
        p = tp / (tp + fp) if tp + fp else 0.0
        out.update(recall=r, false_negative_rate=1 - r, precision=p, f1=2 * p * r / (p + r) if p + r else 0.0)
        if fp + tn:
            out.update(roc_auc=float(roc_auc_score(a, score)), pr_auc=float(average_precision_score(a, score)))
            f = out["false_positive_rate"]
            out["precision_at_prevalence"] = {
                str(q): (r * q / (r * q + f * (1 - q)) if r * q + f * (1 - q) else 0.0) for q in (0.01, 0.001)}
    return out


def session_ci(score, d, t, n=2000, seed=0) -> dict:
    rng, caps = np.random.default_rng(seed), np.unique(d["capture"])
    if len(caps) < 3:
        return {"note": f"only {len(caps)} capture(s): no session interval"}
    per = []
    for c in caps:
        m = d["capture"] == c
        a, hit = d["y"][m] != 0, score[m] >= t
        per.append([(a & hit).sum(), a.sum(), (~a & hit).sum(), (~a).sum()])
    per = np.array(per, float)
    s = per[rng.integers(0, len(caps), (n, len(caps)))].sum(1)
    return {"sessions": len(caps), "recall": np.percentile(s[:, 0] / s[:, 1], [2.5, 97.5]).tolist(),
            "false_positive_rate": np.percentile(s[:, 2] / s[:, 3], [2.5, 97.5]).tolist()}


def evaluate(P, score, d, t, held_out) -> dict:
    out = {"flows": len(score), "threshold": t, **binary(score, d["y"], t), "interval_95_by_session": session_ci(score, d, t)}
    benign = d["y"] == 0
    out["fpr_interval_95_wilson"] = wilson(int((score[benign] >= t).sum()), int(benign.sum()))
    if (d["y"] != 0).any():
        rec = tool_recall(score, d, t)
        out["recall_by_tool"] = {k: {"recall": v, "flows": int((d["tool"] == k).sum()), "held_out": k in held_out}
                                 for k, v in rec.items()}
        for name, want in (("known", False), ("held_out", True)):
            v = [r for k, r in rec.items() if (k in held_out) == want]
            out[f"mean_tool_recall_{name}"] = float(np.mean(v)) if v else None
        pred = np.where(score >= t, 1 + P[:, 1:].argmax(1), 0)
        present = sorted(set(d["y"].tolist()) | set(pred.tolist()))
        p, r, f, n = precision_recall_fscore_support(d["y"], pred, labels=present, zero_division=0)
        out["per_class"] = {ATTACK_CLASSES[k]: {"precision": p[i], "recall": r[i], "f1": f[i], "flows": int(n[i])}
                            for i, k in enumerate(present)}
        out["confusion_matrix"] = {"labels": [ATTACK_CLASSES[k] for k in present],
                                   "rows_true_columns_predicted": confusion_matrix(d["y"], pred, labels=present).tolist()}
        new = ~d["seen_in_train"]
        out["without_rows_seen_in_training"] = {"flows": int(new.sum()), **binary(score[new], d["y"][new], t)}
    return out


def legacy(d: dict) -> np.ndarray:
    """The v1.2.0 model's own alert decision on the same flows."""
    from ngfw.models.engine import DetectionEngine
    eng = DetectionEngine.load("artifacts/model")
    df = pd.DataFrame(d["L"], columns=TABULAR_FEATURES)
    df["src_ip"], df["dst_ip"], df["flow_id"] = d["src"], d["dst"], "x"
    out = []
    for i in range(0, len(df), 2000):
        out += [x.label != "BENIGN" for x in eng.predict(df.iloc[i:i + 2000].reset_index(drop=True), d["S"][i:i + 2000])]
    return np.array(out, float)


GROUPS = {
    "context": [i for i, f in enumerate(FEATURES) if f.startswith("ctx_")],
    "outcome": [i for i, f in enumerate(FEATURES) if f.startswith("outcome_") or f in ("rst_cnt", "fin_cnt")],
    "timing": [i for i, f in enumerate(FEATURES) if f.startswith("iat_") or f in ("duration_ms", "data_per_s", "pkts_per_s")],
}


def evasion(proba, score_of, d, t) -> dict:
    """Change feature values the way an attacker might try to. These are not real attacks."""
    a = take(d, d["y"] != 0)
    col = {f: i for i, f in enumerate(FEATURES)}

    def run(edit) -> dict:
        raw = a["X"].astype(np.float64)         # a copy

        def scale(names, k):
            for f in names:
                raw[:, col[f]] = np.log1p(np.expm1(raw[:, col[f]]) * k)
        edit(scale)
        s = score_of(proba({**a, "X": raw.astype(np.float32)}))
        return {"flow_recall": float((s >= t).mean()),
                "mean_tool_recall": float(np.mean([(s[a["tool"] == k] >= t).mean() for k in np.unique(a["tool"])]))}
    slow = ["duration_ms", "iat_mean_ms", "iat_std_ms", "iat_max_ms"]
    rates = ["data_per_s", "pkts_per_s"]
    ctx = [f for f in FEATURES if f.startswith("ctx_") and f not in ("ctx_failed_ratio", "ctx_same_target_data")]
    out = {"none": run(lambda s: None)}
    for k in (2, 5, 10):
        out[f"padding_x{k}"] = run(lambda s, k=k: s(["fwd_data_bytes", "fwd_data_per_pkt", "data_per_s"], k))
        out[f"slower_x{k}"] = run(lambda s, k=k: (s(slow, k), s(rates, 1 / k), s(ctx, 1 / k)))
        out[f"split_over_{k}_sources"] = run(lambda s, k=k: s(ctx, 1 / k))
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--model", help="where to save the chosen model")
    ap.add_argument("--seeds", type=int, default=3)
    a = ap.parse_args()
    if os.path.exists(a.out):
        sys.exit(f"{a.out} already exists: results are never overwritten")
    if a.model and os.path.exists(a.model):
        sys.exit(f"{a.model} already exists: models are never overwritten")
    started = time.time()
    data, manifest = load(a.data)
    tr_all, va, ca, te, ext = (data[k] for k in ("train", "select", "calibrate", "test", "external_test"))
    kinds = {c["name"]: c["kind"] for c in manifest["captures"]}
    is_lab = np.array([kinds[c] == "lab" for c in tr_all["capture"]])
    held_out = {t for c in manifest["captures"] for t in c.get("held_out_tools", [])}
    for k in ("train", "select", "calibrate"):
        assert not held_out & set(data[k]["tool"].tolist()), f"held-out tool in {k}"
    tr = cap_training(tr_all)
    res: dict = {"dataset_id": manifest["dataset_id"], "feature_version": VERSION, "features": FEATURES,
                 "splits": manifest["splits"], "training_flows_after_cap": len(tr["y"]), "held_out_tools": sorted(held_out),
                 "environment": {"python": platform.python_version(), "machine": platform.machine(),
                                 "torch": torch.__version__, "cpus": os.cpu_count()}}

    # ---- 1. choose a model, using select only
    print("training", flush=True)
    runs = {s: train_all(tr, va, s) for s in range(a.seeds)}
    sel = {}
    for name in runs[0]["proba"]:
        seeds = [0] if name in DETERMINISTIC else list(runs)
        rows = [selection_score(runs[s]["proba"][name](va), va) for s in seeds]
        m = [r["mean_tool_recall"] for r in rows]
        sel[name] = {"mean_tool_recall": float(np.mean(m)), "range": [min(m), max(m)], "seeds": len(seeds),
                     "pr_auc_mean": float(np.mean([r["pr_auc"] for r in rows])), "seed_0": rows[0],
                     "train_seconds_seed_0": runs[0]["seconds"][name]}
    best = max(sel[n]["mean_tool_recall"] for n in SIMPLEST_FIRST)
    chosen = next(n for n in SIMPLEST_FIRST if sel[n]["mean_tool_recall"] >= best - 0.01)
    res["selection"] = {"rule": "simplest model within 0.01 of the best mean per-tool recall at 1% FPR on select",
                        "scores": sel, "best": best, "chosen": chosen}
    print("chosen:", chosen, {k: round(v["mean_tool_recall"], 4) for k, v in sel.items()}, flush=True)

    # ---- 2, 3. calibrate, then set the threshold, on different sessions
    caps = sorted(set(ca["capture"].tolist()))
    half = np.isin(ca["capture"], caps[:len(caps) // 2])
    cal, thr = take(ca, half), take(ca, ~half)

    def finish(proba):
        iso = IsotonicRegression(y_min=0, y_max=1, out_of_bounds="clip").fit(1 - proba(cal)[:, 0], cal["y"] != 0)

        def score_of(P):
            # isotonic regression has flat steps; a tiny part of the raw score keeps the ranking
            raw = 1 - P[:, 0]
            return np.clip(0.999 * iso.predict(raw) + 0.001 * raw, 0, 1)
        s = score_of(proba(thr))
        return iso, score_of, threshold_at(s[thr["y"] == 0], ALERT_FPR)

    proba = runs[0]["proba"][chosen]
    iso, score_of, t = finish(proba)
    raw_t, cal_t = 1 - proba(thr)[:, 0], score_of(proba(thr))
    res["calibration"] = {"calibration_sessions": caps[:len(caps) // 2], "threshold_sessions": caps[len(caps) // 2:],
                          "threshold": t, "target_fpr": ALERT_FPR,
                          "on_threshold_sessions": {"ece_before": ece(raw_t, thr["y"] != 0),
                                                    "ece_after": ece(cal_t, thr["y"] != 0), **binary(cal_t, thr["y"], t)}}

    # ---- 4. everything above is now fixed. Score the test splits.
    print("testing", flush=True)
    tests = {"test": te, "external_test": ext}
    res["chosen_model"] = {k: evaluate(proba(d), score_of(proba(d)), d, t, held_out) for k, d in tests.items()}
    res["chosen_model"]["test"]["ece_before"] = ece(1 - proba(te)[:, 0], te["y"] != 0)
    res["chosen_model"]["test"]["ece_after"] = ece(score_of(proba(te)), te["y"] != 0)

    res["all_models"] = {}
    for name in runs[0]["proba"]:
        rows = []
        for s in ([0] if name in DETERMINISTIC else runs):
            p = runs[s]["proba"][name]
            _, so, tt = finish(p)
            row = {}
            for k, d in tests.items():
                b = binary(so(p(d)), d["y"], tt)
                row[f"{k}_fpr"] = b["false_positive_rate"]
                if k == "test":
                    rec = tool_recall(so(p(d)), d, tt)
                    row.update(test_recall=b["recall"], test_pr_auc=b["pr_auc"],
                               known_tool_recall=float(np.mean([v for x, v in rec.items() if x not in held_out])),
                               held_out_tool_recall=float(np.mean([v for x, v in rec.items() if x in held_out])))
            rows.append(row)
        res["all_models"][name] = {k: {"mean": float(np.mean([r[k] for r in rows])),
                                       "range": [min(r[k] for r in rows), max(r[k] for r in rows)]} for k in rows[0]}

    print("v1.2.0 model", flush=True)
    res["v1_2_0_model"] = {}
    for k, d in {**tests, "ctu_normal_20": take(tr_all, ~is_lab)}.items():
        s = legacy(d)
        r = {m: v for m, v in binary(s, d["y"], 0.5).items() if m not in ("roc_auc", "pr_auc")}   # yes/no output only
        r["flows"] = len(s)
        if k == "test":
            r["recall_by_tool"] = tool_recall(s, d, 0.5)
        res["v1_2_0_model"][k] = r

    print("trained on lab traffic only", flush=True)
    lab_tr = cap_training(take(tr_all, is_lab))
    res["lab_only_training"] = {}
    for name in dict.fromkeys([chosen, "gradient_boosting", "random_forest", "logistic_regression"]):
        p = fit(name, lab_tr, va, 0)[0] if name != "ensemble" else train_all(lab_tr, va, 0)["proba"]["ensemble"]
        _, so, tt = finish(p)
        res["lab_only_training"][name] = {
            k: {m: v for m, v in binary(so(p(d)), d["y"], tt).items() if m in ("false_positive_rate", "recall", "pr_auc")}
            for k, d in {**tests, "ctu_normal_20": take(tr_all, ~is_lab)}.items()}
    # how easily can normal lab traffic be told apart from normal CTU traffic?
    b = take(tr_all, tr_all["y"] == 0)
    lab_b = np.array([kinds[c] == "lab" for c in b["capture"]]).astype(int)
    test_b = take(te, te["y"] == 0)
    m = HistGradientBoostingClassifier(max_iter=100, random_state=0).fit(b["X"], lab_b)
    res["domain_gap"] = {
        "question": "can a model tell normal lab traffic from normal CTU traffic? (unseen captures; 0.5 = no, 1.0 = always)",
        "roc_auc": float(roc_auc_score(np.r_[np.ones(len(test_b["y"])), np.zeros(len(ext["y"]))],
                                       m.predict_proba(np.r_[test_b["X"], ext["X"]])[:, 1]))}

    print("ablations", flush=True)
    every = set(range(len(FEATURES)))
    variants = {"all_features": sorted(every), **{f"without_{g}": sorted(every - set(i)) for g, i in GROUPS.items()},
                "context_only": GROUPS["context"]}
    res["feature_ablation"] = {"model": "gradient_boosting", "note": "measured on select, so it never affected the test"}
    for name, cols in variants.items():
        p = fit("gradient_boosting", tr, va, 0, cols=cols)[0]
        s = selection_score(p(va), va)
        res["feature_ablation"][name] = {"features": len(cols), "mean_tool_recall_at_1pct_fpr": s["mean_tool_recall"],
                                         "pr_auc": s["pr_auc"]}
    res["ensemble_ablation"] = {"note": "each version is stacked on select and scored on calibrate, never on test"}
    for gone in [None, *ENSEMBLE]:
        parts = {k: runs[0]["proba"][k] for k in ENSEMBLE if k != gone}
        s = selection_score(fit("ensemble", tr, va, 0, parts=parts)[0](ca), ca)
        res["ensemble_ablation"][f"without_{gone}" if gone else "all_parts"] = {
            "mean_tool_recall_at_1pct_fpr": s["mean_tool_recall"], "pr_auc": s["pr_auc"]}
    s = selection_score(runs[0]["proba"]["gradient_boosting"](ca), ca)
    res["ensemble_ablation"]["gradient_boosting_alone"] = {"mean_tool_recall_at_1pct_fpr": s["mean_tool_recall"],
                                                           "pr_auc": s["pr_auc"]}
    res["evasion"] = {"note": "feature values changed directly; not real attacks, and not proof of robustness",
                      "results": evasion(proba, score_of, te, t)}

    if a.model:
        from ngfw.models.flow_engine import FlowEngine
        if chosen not in FlowEngine.SUPPORTED:
            res["saved_model"] = None
            print(f"the chosen model ({chosen}) cannot be served by FlowEngine; nothing was saved")
        else:
            fitted = fit(chosen, tr, va, 0)
            assert np.allclose(fitted[0](va), proba(va)), "retraining gave a different model"
            scaler = None
            if chosen == "logistic_regression":
                scaler = StandardScaler().fit(tr["X"])
            benign = tr["X"][tr["y"] == 0]
            eng = FlowEngine(chosen, fitted[1], scaler, iso, t, np.median(benign, axis=0),
                             {"dataset_id": manifest["dataset_id"], "feature_version": VERSION,
                              "selection": {"chosen": chosen, "best": best}, "calibration": res["calibration"],
                              "test": res["chosen_model"]["test"], "external_test": res["chosen_model"]["external_test"]})
            eng.save(a.model, baseline=tr["X"])
            again = FlowEngine.load(a.model)
            assert np.allclose(again.score_matrix(te["X"])[1], score_of(proba(te))), "the saved model scores differently"
            res["saved_model"] = again.manifest["model_version"]
    res["seconds"] = round(time.time() - started, 1)
    os.makedirs(a.out)
    with open(os.path.join(a.out, "results.json"), "w") as f:
        json.dump(res, f, indent=1, default=float)
    with open(os.path.join(a.data, "MANIFEST.json")) as src, open(os.path.join(a.out, "dataset_manifest.json"), "w") as f:
        f.write(src.read())
    print(f"saved to {a.out} in {res['seconds']}s")


if __name__ == "__main__":
    main()
