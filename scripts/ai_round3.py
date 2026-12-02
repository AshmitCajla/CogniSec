"""Round 3 of docs/EXPERIMENTAL_METHODOLOGY.md: choose on tools that are not in training, then test on new ones.

    python -m scripts.ai_round3 build --lab LAB_DIR --ctu20 FILE --ctu27 FILE --data NEW_DATASET_DIR
    python -m scripts.ai_round3 run --data DATASET_DIR --current artifacts/flow_model --out OUT --model NEW_MODEL_DIR
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402
from sklearn.isotonic import IsotonicRegression  # noqa: E402
from sklearn.model_selection import GroupKFold  # noqa: E402

from ngfw.data.capture_dataset import build, load  # noqa: E402
from ngfw.data.features import FEATURES, VERSION  # noqa: E402
from ngfw.data.schema import ATTACK_CLASSES  # noqa: E402
from ngfw.models.flow_engine import FlowEngine  # noqa: E402
from scripts.ai_experiments import ALERT_FPR, SELECT_FPR, binary, ece, evaluate, take  # noqa: E402
from scripts.ai_round2 import MODELS, VIEW_FPR, cap, each_view_threshold, train, view_recall  # noqa: E402
from scripts.traffic_sessions import KNOWN  # noqa: E402

TRAIN_EXTRA = ["nping_syn_flood", "slowloris"]
SELECT_ONLY = ["py_random_scan", "py_conn_flood", "ssh_client_bruteforce", "dns_tunnel_hex"]
ALLOWED = {"train": {*KNOWN, *TRAIN_EXTRA}, "select": {*KNOWN, *TRAIN_EXTRA, *SELECT_ONLY}, "calibrate": set(KNOWN)}


def split_of(session: str) -> str:
    """Sessions already studied in rounds 1 and 2 become development data. Only r3test-* are tested."""
    for prefix, split in (("r3test-", "test"), ("r2test-", "select"), ("test-", "train"), ("train-", "train"),
                          ("select-", "select"), ("calibrate-", "calibrate")):
        if session.startswith(prefix):
            return split
    raise ValueError(f"unexpected session {session!r}")


def known_and_new(score, d, t) -> dict:
    """Mean recall over every (view, tool) pair: for tools in training, for the others, and the mean of both."""
    pairs = [(tool in ALLOWED["train"], r) for v in view_recall(score, d, t).values() for tool, r in v.items()]
    known, new = [r for k, r in pairs if k], [r for k, r in pairs if not k]
    out = {"known": float(np.mean(known)), "new": float(np.mean(new)) if new else None}
    out["score"] = (out["known"] + out["new"]) / 2 if new else out["known"]
    return out


def psi(a: np.ndarray, b: np.ndarray, bins: int = 10) -> float:
    edges = np.unique(np.quantile(a, np.linspace(0, 1, bins + 1)[1:-1]))
    p, q = (np.bincount(np.searchsorted(edges, x), minlength=len(edges) + 1) / len(x) + 1e-4 for x in (a, b))
    return float(((p - q) * np.log(p / q)).sum())


def cross_validate(name: str, tr: dict) -> dict:
    """Five folds, split by session. Reported only: the plan chooses with ``select``."""
    rows = []
    for fit_i, val_i in GroupKFold(5).split(tr["X"], groups=tr["capture"]):
        a, b = take(tr, fit_i), take(tr, val_i)
        assert not set(a["capture"]) & set(b["capture"])
        s = 1 - train(name, a, 0)[0](b)[:, 0]
        rows.append(known_and_new(s, b, each_view_threshold(s, b, SELECT_FPR, VIEW_FPR))["known"])
    return {"mean_known_recall": float(np.mean(rows)), "std": float(np.std(rows)), "folds": rows}


def replacement(new: dict, old: dict) -> dict:
    """The rule fixed before testing. Every condition must be true, or the current model stays."""
    nm, om = new["test/mixed"], old["test/mixed"]
    checks = {
        "new tools, shared address: recall at least 5 points higher":
            nm["mean_tool_recall_held_out"] - om["mean_tool_recall_held_out"] >= 0.05,
        "known tools, shared address: recall at most 2 points lower":
            om["mean_tool_recall_known"] - nm["mean_tool_recall_known"] <= 0.02,
        "false alarms at most 1% in every test view":
            all(v["false_positive_rate"] <= 0.01 for k, v in new.items() if k.startswith("test/")),
        "CTU-Normal-27 false alarms: upper end of the 95% interval at most 0.1%":
            new["external_test/normal"]["fpr_interval_95_wilson"][1] <= 0.001,
    }
    return {"checks": {k: bool(v) for k, v in checks.items()}, "replace": bool(all(checks.values()))}


def run(a, test_prefix: str = "r3test-", round_no: int = 3) -> None:
    for p in (a.out, a.model):
        if os.path.exists(p):
            sys.exit(f"{p} already exists: results and models are never overwritten")
    started = time.time()
    data, manifest = load(a.data)
    va, ca, te, ext = (data[k] for k in ("select", "calibrate", "test", "external_test"))
    tr = cap(data["train"])
    new_tools = {t for c in manifest["captures"] for t in c.get("held_out_tools", [])}
    for split, tools in ALLOWED.items():
        seen = set(data[split]["tool"][data[split]["y"] != 0].tolist())
        assert seen <= tools and not seen & new_tools, (split, seen)
    assert all(c.startswith(test_prefix) for c in te["capture"])
    res: dict = {"round": round_no, "dataset_id": manifest["dataset_id"], "feature_version": VERSION, "splits": manifest["splits"],
                 "train_tools": sorted(ALLOWED["train"]), "select_only_tools": SELECT_ONLY, "new_test_tools": sorted(new_tools),
                 "training_flows_after_cap": {ATTACK_CLASSES[k]: n for k, n in sorted(Counter(tr["y"].tolist()).items())}}

    # 1. choose, using select only
    models, scores = {}, {}
    for name in MODELS:
        rows = []
        for seed in ([0] if name == "logistic_regression" else [0, 1, 2]):
            models[name, seed] = trained = train(name, tr, seed)
            s = 1 - trained[0](va)[:, 0]
            t = each_view_threshold(s, va, SELECT_FPR, VIEW_FPR)
            rows.append({"seed": seed, **known_and_new(s, va, t)})
        scores[name] = {"by_seed": rows, "cross_validation_on_train": cross_validate(name, tr)}
        print(name, json.dumps(scores[name]), flush=True)
    best = max(scores[n]["by_seed"][0]["score"] for n in MODELS)
    chosen = next(n for n in MODELS if scores[n]["by_seed"][0]["score"] >= best - 0.01)
    res["selection"] = {"scores": scores, "best": best, "chosen": chosen}
    print("chosen:", chosen, flush=True)

    # 2. calibrate, then set the threshold on different sessions
    caps = sorted(set(ca["capture"].tolist()))
    half = np.isin(ca["capture"], caps[:len(caps) // 2])
    cal, thr = take(ca, half), take(ca, ~half)
    proba, model, scaler = models[chosen, 0]
    raw_cal = 1 - proba(cal)[:, 0]
    iso = IsotonicRegression(y_min=0, y_max=1, out_of_bounds="clip").fit(raw_cal, cal["y"] != 0)

    def score_of(P):
        raw = 1 - P[:, 0]
        return np.clip(0.999 * iso.predict(raw) + 0.001 * raw, 0, 1)
    t = each_view_threshold(score_of(proba(thr)), thr, None, ALERT_FPR)
    res["calibration"] = {"calibration_sessions": caps[:len(caps) // 2], "threshold_sessions": caps[len(caps) // 2:],
                          "threshold": t, "target_fpr_in_each_view": ALERT_FPR,
                          "on_threshold_sessions": {str(v): binary(score_of(proba(take(thr, thr["view"] == v))),
                                                                   thr["y"][thr["view"] == v], t)
                                                    for v in np.unique(thr["view"])}}

    # 3. everything is fixed: test the chosen model and the current one, once, on the same data
    def test(P_of, s_of, threshold):
        out = {}
        for split, d in (("test", te), ("external_test", ext)):
            for v in np.unique(d["view"]):
                part = take(d, d["view"] == v)
                P, s = P_of(part), s_of(part)
                out[f"{split}/{v}"] = {**evaluate(P, s, part, threshold, new_tools), "ece": ece(s, part["y"] != 0)}
        return out
    current = FlowEngine.load(a.current)
    res["current_model"] = {"version": current.manifest["model_version"], "threshold": current.threshold,
                            "results": test(lambda d: current.score_matrix(d["X"])[0],
                                            lambda d: current.score_matrix(d["X"])[1], current.threshold)}
    res["chosen_model"] = {"name": chosen, "threshold": t, "results": test(proba, lambda d: score_of(proba(d)), t)}
    res["replacement_rule"] = replacement(res["chosen_model"]["results"], res["current_model"]["results"])
    normal = {k: d["X"][(d["y"] == 0) & (d["view"] == "normal")] for k, d in (("train", tr), ("test", te), ("ctu27", ext))}
    res["drift_psi_of_normal_traffic_from_training"] = {
        k: dict(sorted(((f, psi(normal["train"][:, i], normal[k][:, i])) for i, f in enumerate(FEATURES)),
                       key=lambda kv: -kv[1])[:10]) for k in ("test", "ctu27")}

    r = res["chosen_model"]["results"]
    metrics = {"round": round_no, "dataset_id": manifest["dataset_id"], "feature_version": VERSION,
               "selection": {"chosen": chosen, "best": best}, "calibration": res["calibration"],
               "test": r["test/normal"], "test_mixed": r["test/mixed"], "test_cold": r["test/cold"],
               "external_test": r["external_test/normal"], "external_test_cold": r["external_test/cold"]}
    eng = FlowEngine(chosen, model, scaler, iso, t, np.median(tr["X"][tr["y"] == 0], axis=0), metrics)
    eng.save(a.model, baseline=tr["X"][tr["view"] == "normal"])
    again = FlowEngine.load(a.model)
    assert np.allclose(again.score_matrix(te["X"])[1], score_of(proba(te))), "the saved model scores differently"
    res["candidate_model"] = again.manifest["model_version"]
    res["seconds"] = round(time.time() - started, 1)
    os.makedirs(a.out)
    with open(os.path.join(a.out, "results.json"), "w") as f:
        json.dump(res, f, indent=1, default=float)
    with open(os.path.join(a.data, "MANIFEST.json")) as src, open(os.path.join(a.out, "dataset_manifest.json"), "w") as f:
        f.write(src.read())
    print(json.dumps(res["replacement_rule"], indent=1))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    for x in ("--lab", "--ctu20", "--ctu27", "--data"):
        b.add_argument(x, required=True)
    r = sub.add_parser("run")
    for x in ("--data", "--current", "--out", "--model"):
        r.add_argument(x, required=True)
    a = ap.parse_args()
    if a.cmd == "run":
        return run(a)
    m = build(a.lab, [("ctu-normal-20", a.ctu20, "train"), ("ctu-normal-27", a.ctu27, "external_test")], a.data,
              with_views=True, plan={"split_of": split_of, "allowed": ALLOWED})
    print("dataset", m["dataset_id"])


if __name__ == "__main__":
    main()
