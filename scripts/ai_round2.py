"""Round 2 of docs/EXPERIMENTAL_METHODOLOGY.md: realistic context, and new test sessions.

    python -m scripts.ai_round2 --data DATASET_DIR --out OUT_DIR --model MODEL_DIR
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402
from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.isotonic import IsotonicRegression  # noqa: E402
from sklearn.preprocessing import StandardScaler  # noqa: E402

from ngfw.data.capture_dataset import load  # noqa: E402
from ngfw.data.features import FEATURES, VERSION  # noqa: E402
from ngfw.models.flow_engine import FlowEngine  # noqa: E402
from scripts.ai_experiments import (ALERT_FPR, PER_TOOL_CAP, SELECT_FPR, binary, ece, evaluate, fit, full,  # noqa: E402
                                    take, threshold_at, tool_recall, weights)

MODELS = ["logistic_regression", "gradient_boosting", "random_forest"]     # simplest first
VIEW_FPR = 0.02


def train(name: str, tr: dict, seed: int):
    if name == "random_forest":
        m = RandomForestClassifier(200, max_depth=16, min_samples_leaf=4, n_jobs=-1, random_state=seed)
        m.fit(tr["X"], tr["y"], sample_weight=weights(tr["y"]))
        return (lambda d: full(m.predict_proba(d["X"]), m.classes_)), m, None
    proba, m = fit(name, {**tr, "S": None}, {**tr, "S": None}, seed)
    # the same scaler that fit() makes, so it can be saved with the model
    return proba, m, StandardScaler().fit(tr["X"]) if name == "logistic_regression" else None


def cap(d: dict, seed: int = 0) -> dict:
    rng, keep = np.random.default_rng(seed), []
    group = np.array([f"{c}/{t}/{v}" for c, t, v in zip(d["capture"], d["tool"], d["view"])])
    for g in np.unique(group):
        idx = np.flatnonzero(group == g)
        keep.append(rng.choice(idx, PER_TOOL_CAP, replace=False)
                    if d["y"][idx[0]] != 0 and len(idx) > PER_TOOL_CAP else idx)
    return take(d, np.sort(np.concatenate(keep)))


def each_view_threshold(score, d, overall: float | None, per_view: float) -> float:
    """The lowest threshold that meets every false-alarm limit."""
    benign = d["y"] == 0
    t = [threshold_at(score[benign & (d["view"] == v)], per_view) for v in np.unique(d["view"][benign])]
    return max([*t, *([threshold_at(score[benign], overall)] if overall is not None else [])])


def view_recall(score, d, t) -> dict:
    return {str(v): tool_recall(score[d["view"] == v], take(d, d["view"] == v), t) for v in np.unique(d["view"])}


def mean_recall(per_view: dict) -> float:
    return float(np.mean([r for v in per_view.values() for r in v.values()]))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--model", required=True)
    a = ap.parse_args()
    for p in (a.out, a.model):
        if os.path.exists(p):
            sys.exit(f"{p} already exists: results and models are never overwritten")
    started = time.time()
    data, manifest = load(a.data)
    va, ca, te, ext = (data[k] for k in ("select", "calibrate", "test", "external_test"))
    tr = cap(data["train"])
    held_out = {t for c in manifest["captures"] for t in c.get("held_out_tools", [])}
    for k in ("train", "select", "calibrate"):
        assert not held_out & set(data[k]["tool"].tolist()), f"held-out tool in {k}"
    assert all(c.startswith("r2test-") for c in te["capture"]), "round 2 must use only new test sessions"
    res: dict = {"round": 2, "dataset_id": manifest["dataset_id"], "feature_version": VERSION, "splits": manifest["splits"],
                 "training_flows_after_cap": len(tr["y"]), "held_out_tools": sorted(held_out)}

    # 1. choose, using select only
    scores, models = {}, {}
    for name in MODELS:
        rows = []
        for seed in ([0] if name == "logistic_regression" else [0, 1, 2]):
            trained = train(name, tr, seed)
            models[name, seed] = trained
            s = 1 - trained[0](va)[:, 0]
            t = each_view_threshold(s, va, SELECT_FPR, VIEW_FPR)
            rows.append({"seed": seed, "mean_recall": mean_recall(view_recall(s, va, t)), "by_view": view_recall(s, va, t)})
        scores[name] = {"mean_recall_seed_0": rows[0]["mean_recall"], "all_seeds": [r["mean_recall"] for r in rows],
                        "by_view_seed_0": rows[0]["by_view"]}
        print(name, scores[name]["all_seeds"], flush=True)
    best = max(scores[n]["mean_recall_seed_0"] for n in MODELS)
    chosen = next(n for n in MODELS if scores[n]["mean_recall_seed_0"] >= best - 0.01)
    res["selection"] = {"rule": "simplest model within 0.01 of the best mean recall over every view and tool",
                        "scores": scores, "best": best, "chosen": chosen}
    print("chosen:", chosen, flush=True)

    # 2 and 3. calibration and threshold, on different sessions
    caps = sorted(set(ca["capture"].tolist()))
    half = np.isin(ca["capture"], caps[:len(caps) // 2])
    cal, thr = take(ca, half), take(ca, ~half)

    def finish(proba):
        iso = IsotonicRegression(y_min=0, y_max=1, out_of_bounds="clip").fit(1 - proba(cal)[:, 0], cal["y"] != 0)

        def score_of(P):
            raw = 1 - P[:, 0]
            return np.clip(0.999 * iso.predict(raw) + 0.001 * raw, 0, 1)
        return iso, score_of, each_view_threshold(score_of(proba(thr)), thr, None, ALERT_FPR)

    proba, model, scaler = models[chosen, 0]
    iso, score_of, t = finish(proba)
    res["calibration"] = {"calibration_sessions": caps[:len(caps) // 2], "threshold_sessions": caps[len(caps) // 2:],
                          "threshold": t, "target_fpr_in_each_view": ALERT_FPR,
                          "on_threshold_sessions": {str(v): binary(score_of(proba(take(thr, thr["view"] == v))),
                                                                   thr["y"][thr["view"] == v], t)
                                                    for v in np.unique(thr["view"])}}

    # 4. everything is fixed: test
    def test(name, seed=0):
        p = models[name, seed][0]
        _, so, tt = finish(p)
        out = {}
        for split, d in (("test", te), ("external_test", ext)):
            for v in np.unique(d["view"]):
                part = take(d, d["view"] == v)
                out[f"{split}/{v}"] = evaluate(p(part), so(p(part)), part, tt, held_out)
        return out
    res["chosen_model"] = test(chosen)
    for k in ("normal", "mixed", "cold"):
        part = take(te, te["view"] == k)
        res["chosen_model"][f"test/{k}"]["ece_after"] = ece(score_of(proba(part)), part["y"] != 0)
    res["all_models"] = {}
    for name, seed in models:
        r = res["chosen_model"] if (name, seed) == (chosen, 0) else test(name, seed)
        res["all_models"][f"{name}/seed-{seed}"] = {
            k: {m: v.get(m) for m in ("false_positive_rate", "recall", "mean_tool_recall_known", "mean_tool_recall_held_out")}
            for k, v in r.items()}

    metrics = {"round": 2, "dataset_id": manifest["dataset_id"], "feature_version": VERSION,
               "selection": {"chosen": chosen, "best": best}, "calibration": res["calibration"],
               "test": res["chosen_model"]["test/normal"], "test_mixed": res["chosen_model"]["test/mixed"],
               "test_cold": res["chosen_model"]["test/cold"], "external_test": res["chosen_model"]["external_test/normal"],
               "external_test_cold": res["chosen_model"]["external_test/cold"]}
    eng = FlowEngine(chosen, model, scaler, iso, t, np.median(tr["X"][tr["y"] == 0], axis=0), metrics)
    eng.save(a.model, baseline=tr["X"][tr["view"] == "normal"])
    again = FlowEngine.load(a.model)
    assert np.allclose(again.score_matrix(te["X"])[1], score_of(proba(te))), "the saved model scores differently"
    res["saved_model"] = again.manifest["model_version"]
    res["features"] = FEATURES
    res["seconds"] = round(time.time() - started, 1)
    os.makedirs(a.out)
    with open(os.path.join(a.out, "results.json"), "w") as f:
        json.dump(res, f, indent=1, default=float)
    with open(os.path.join(a.data, "MANIFEST.json")) as src, open(os.path.join(a.out, "dataset_manifest.json"), "w") as f:
        f.write(src.read())
    print("saved", res["saved_model"])


if __name__ == "__main__":
    main()
