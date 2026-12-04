"""The proposal's five-model ensemble on CogniSecure's own round 4 dataset (docs/PROPOSAL_ML_RESULTS.md).

    python -m scripts.proposal_ml_round4 --data DATASET_DIR --current artifacts/flow_model \
        --out artifacts/experiments/proposal-ml/round-4-ensemble

Same splits and procedure as ``scripts/ai_round4.py``: train on ``train`` (capped as in round 2), choose
epochs and fit the learned aggregation layer on ``select`` (split by session into two halves), calibrate
on half of ``calibrate`` and set the alert threshold on the other half (0.5% false alarms in each view),
then score ``test`` (r4test-*, eight tools never used before) and CTU-Normal-27 once.

Nothing is saved as a model and ``artifacts/flow_model`` is only read: the shipped model is scored on the
same rows for comparison. The round 4 dataset has no packet sequences, so the CNN, LSTM and Transformer
read the 33 flow features as a sequence (``scripts/proposal_ml_nets.py``); the GNN is the project's
E-GraphSAGE over the host graph.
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
import torch  # noqa: E402
from sklearn.isotonic import IsotonicRegression  # noqa: E402
from sklearn.preprocessing import StandardScaler  # noqa: E402

import scripts.proposal_ml_nets as nets  # noqa: E402
from ngfw.data.capture_dataset import load  # noqa: E402
from ngfw.data.schema import ATTACK_CLASSES  # noqa: E402
from ngfw.models.flow_engine import FlowEngine  # noqa: E402
from ngfw.models.training import gnn_predict, train_gnn  # noqa: E402
from scripts.ai_experiments import ALERT_FPR, ece, evaluate, take  # noqa: E402
from scripts.ai_round2 import cap, each_view_threshold, train  # noqa: E402

C = len(ATTACK_CLASSES)
EPOCHS = {"cnn": 10, "lstm": 6, "transformer": 6, "gnn": 12}
MEMBERS = ("cnn", "lstm", "transformer", "gnn")


def full(P, classes):
    out = np.zeros((len(P), C))
    out[:, np.asarray(classes, int)] = P
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", required=True)
    ap.add_argument("--current", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--seeds", type=int, nargs="+", default=[0])
    a = ap.parse_args()
    if os.path.exists(os.path.join(a.out, "results.json")):
        sys.exit("results are never overwritten")
    os.makedirs(a.out, exist_ok=True)
    started = time.time()
    data, manifest = load(a.data)
    va, ca, te, ext = (data[k] for k in ("select", "calibrate", "test", "external_test"))
    tr = cap(data["train"])
    new_tools = {t for c in manifest["captures"] for t in c.get("held_out_tools", [])}
    assert not new_tools & set(tr["tool"].tolist()) and not new_tools & set(va["tool"].tolist())
    sel_caps = sorted(set(va["capture"].tolist()))
    selA, selB = take(va, np.isin(va["capture"], sel_caps[0::2])), take(va, np.isin(va["capture"], sel_caps[1::2]))
    caps = sorted(set(ca["capture"].tolist()))
    half = np.isin(ca["capture"], caps[:len(caps) // 2])
    cal, thr = take(ca, half), take(ca, ~half)
    sc = StandardScaler().fit(tr["X"])

    def Z(d):
        return np.clip(sc.transform(d["X"]), -8, 8).astype(np.float32)

    splits = {"selB": selB, "cal": cal, "thr": thr, "test": te, "ext": ext}
    current = FlowEngine.load(a.current)
    res = {"dataset_id": manifest["dataset_id"], "new_test_tools": sorted(new_tools), "epochs": EPOCHS,
           "select_halves": {"epoch_choice": sel_caps[0::2], "aggregation_layer": sel_caps[1::2]},
           "calibration_sessions": caps[:len(caps) // 2], "threshold_sessions": caps[len(caps) // 2:],
           "training_rows_after_cap": len(tr["y"]), "seeds": a.seeds,
           "environment": {"python": platform.python_version(), "torch": torch.__version__, "cpus": os.cpu_count()},
           "by_seed": {}}

    def finish(P_of):
        """Round 3/4 calibration and threshold, from calibrate only."""
        iso = IsotonicRegression(y_min=0, y_max=1, out_of_bounds="clip").fit(1 - P_of["cal"][:, 0], cal["y"] != 0)

        def score(P):
            raw = 1 - P[:, 0]
            return np.clip(0.999 * iso.predict(raw) + 0.001 * raw, 0, 1)
        return score, each_view_threshold(score(P_of["thr"]), thr, None, ALERT_FPR)

    def test_all(P_of, score, t):
        out = {}
        for split, d, key in (("test", te, "test"), ("external_test", ext, "ext")):
            for v in np.unique(d["view"]):
                m = d["view"] == v
                part, P = take(d, m), P_of[key][m]
                s = score(P)
                r = evaluate(P, s, part, t, new_tools)
                r["ece"] = ece(s, part["y"] != 0)
                r.pop("confusion_matrix", None)
                out[f"{split}/{v}"] = r
        return out

    def summary(r):
        keys = ("false_positive_rate", "recall", "mean_tool_recall_known", "mean_tool_recall_held_out", "accuracy",
                "pr_auc")
        return {view: {k: v.get(k) for k in keys} for view, v in r.items()}

    # the shipped model, same rows
    P_cur = {k: current.score_matrix(d["X"])[0] for k, d in splits.items()}
    cur = {k: current.score_matrix(d["X"])[1] for k, d in splits.items()}
    shipped = {}
    for split, d, key in (("test", te, "test"), ("external_test", ext, "ext")):
        for v in np.unique(d["view"]):
            m = d["view"] == v
            r = evaluate(P_cur[key][m], cur[key][m], take(d, m), current.threshold, new_tools)
            r.pop("confusion_matrix", None)
            shipped[f"{split}/{v}"] = r
    res["shipped_model"] = {"version": current.manifest["model_version"], "threshold": current.threshold,
                            "results": shipped, "summary": summary(shipped)}

    for seed in a.seeds:
        nets.set_seed(seed)
        P, timing = {}, {}
        n = tr["X"].shape[1]
        for name, cls in (("cnn", nets.TabCNN), ("lstm", nets.TabLSTM), ("transformer", nets.TabTransformer)):
            nets.set_seed(seed)
            net = cls(n, C)
            timing[name] = nets.fit_net(net, Z(tr), tr["y"], Z(selA), selA["y"], C, EPOCHS[name], name=f"{name} s{seed}")
            P[name] = {k: nets.proba(net, Z(d)) for k, d in splits.items()}
        nets.set_seed(seed)
        t0 = time.time()
        g, info = train_gnn(Z(tr), tr["src"], tr["dst"], tr["y"], C, Z(selA), selA["src"], selA["dst"], selA["y"],
                            epochs=EPOCHS["gnn"], seed=seed)
        timing["gnn"] = {**info, "seconds": round(time.time() - t0, 1)}
        P["gnn"] = {k: gnn_predict(g, Z(d), d["src"], d["dst"]) for k, d in splits.items()}
        t0 = time.time()
        ae, p99 = nets.fit_ae(Z(tr)[tr["y"] == 0], seed=seed)
        timing["autoencoder"] = round(time.time() - t0, 1)
        ratio = {k: nets.ae_score(ae, Z(d)) / (p99 + 1e-9) for k, d in splits.items()}
        P["autoencoder"] = {k: np.c_[1 / (1 + r), r / (1 + r), np.zeros((len(r), C - 2))] for k, r in ratio.items()}
        agg = nets.fit_aggregator(nets.stack_inputs({m: P[m]["selB"] for m in MEMBERS}, ratio["selB"]), selB["y"], seed)
        P["ensemble"] = {k: full(agg.predict_proba(nets.stack_inputs({m: P[m][k] for m in MEMBERS}, ratio[k])),
                                 agg.classes_) for k in splits}
        t0 = time.time()
        gb = train("gradient_boosting", tr, seed)[0]
        timing["gradient_boosting"] = round(time.time() - t0, 1)
        P["gradient_boosting"] = {k: gb(d) for k, d in splits.items()}
        rows = {}
        for name in ("ensemble", "gradient_boosting", *MEMBERS, "autoencoder"):
            score, t = finish(P[name])
            r = test_all(P[name], score, t)
            rows[name] = {"threshold": t, "summary": summary(r)}
            if name in ("ensemble", "gradient_boosting"):
                rows[name]["results"] = r
            print(seed, name, json.dumps(rows[name]["summary"]["test/normal"]), flush=True)
        res["by_seed"][str(seed)] = {"models": rows, "training": timing}
        with open(os.path.join(a.out, "partial.json"), "w") as f:
            json.dump(res, f, indent=1, default=float)
    res["seconds"] = round(time.time() - started, 1)
    with open(os.path.join(a.out, "results.json"), "w") as f:
        json.dump(res, f, indent=1, default=float)
    os.remove(os.path.join(a.out, "partial.json"))
    print("saved", a.out, res["seconds"], "s")


if __name__ == "__main__":
    main()
