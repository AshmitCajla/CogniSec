"""Objective demo: federated learning on the real lab sessions, measured like round 4.

    python -m scripts.objective_federated --data ~/Desktop/Capstone/CogniSecure-datasets/built/round-4 \
        --out artifacts/experiments/objectives/federated.json

Uses the research code in ``ngfw/federated`` unchanged (FedAvg, pairwise-mask secure aggregation,
robust aggregation, the simulated malicious participant) on the round 4 dataset:

* Three clients ("sites"), each holding *different lab sessions* of the round 4 training split:
  site-A = train-01..12, site-B = test-01..08 + the public CTU-Normal-20 capture, site-C = r3test-01..10.
  Each site therefore saw a different set of attack tools (reported in the output).
* The model is the research code's TabularMLP (the shipped model is gradient boosting, which FedAvg cannot
  average). Federated, centralised (all three sites pooled) and local-only (each site alone) use the same
  network, optimiser and number of passes over their data: 15 rounds x 2 local epochs.
* Each trained network then goes through round 4's procedure: isotonic calibration on calibrate-01/02,
  threshold for 0.5% false alarms in every view on calibrate-03/04, one test on r4test-* and CTU-Normal-27.
  The calibrate sessions are treated as held by the coordinator (a limitation: in a real federation they
  would have to be shared or calibration done per site).
* Input standardisation uses mean and variance aggregated from per-site counts, sums and sums of squares.
* Poisoning: a fourth, malicious client (the research code's model: labels every flow benign, boosts its
  update x5 and claims twice the largest dataset) against FedAvg and the robust aggregators.
* Secure aggregation: checks that the masked FedAvg gives the same model as the plain one, and that the
  X25519 pairwise masks (``secure_agg.py``) cancel on real updates while hiding each one.

The round 4 gradient-boosting results are copied from artifacts/experiments/round-4/results.json for
reference; nothing here retrains or changes the shipped model.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402
import torch  # noqa: E402
from sklearn.isotonic import IsotonicRegression  # noqa: E402

from ngfw.data.capture_dataset import load  # noqa: E402
from ngfw.data.schema import ATTACK_CLASSES  # noqa: E402
from ngfw.federated import secure_agg  # noqa: E402
from ngfw.federated.fedavg import Node, federated_training, flat, local_train  # noqa: E402
from ngfw.models.nets import TabularMLP  # noqa: E402
from scripts.ai_experiments import ALERT_FPR, evaluate, take  # noqa: E402
from scripts.ai_round2 import cap, each_view_threshold  # noqa: E402

SITES = {"site-A": ("train-",), "site-B": ("test-", "ctu-normal-20"), "site-C": ("r3test-",)}
C = len(ATTACK_CLASSES)


def site_of(capture: str) -> str:
    for name, prefixes in SITES.items():
        if capture.startswith(prefixes):
            return name
    raise ValueError(capture)


def proba(model: torch.nn.Module, X: np.ndarray) -> np.ndarray:
    with torch.no_grad():
        return torch.softmax(model(torch.from_numpy(X)), 1).numpy()


def assess(model, data: dict, mu, sd, new_tools: set) -> dict:
    """Round 4's calibrate -> threshold -> test, for one trained network."""
    std = lambda d: ((d["X"] - mu) / sd).astype(np.float32)  # noqa: E731
    ca, te, ext = data["calibrate"], data["test"], data["external_test"]
    caps = sorted(set(ca["capture"].tolist()))
    half = np.isin(ca["capture"], caps[:len(caps) // 2])
    cal, thr = take(ca, half), take(ca, ~half)
    iso = IsotonicRegression(y_min=0, y_max=1, out_of_bounds="clip").fit(1 - proba(model, std(cal))[:, 0], cal["y"] != 0)

    def score(P):
        raw = 1 - P[:, 0]
        return np.clip(0.999 * iso.predict(raw) + 0.001 * raw, 0, 1)
    t = each_view_threshold(score(proba(model, std(thr))), thr, None, ALERT_FPR)
    out = {"threshold": float(t)}
    for split, d in (("test", te), ("external_test", ext)):
        for v in np.unique(d["view"]):
            part = take(d, d["view"] == v)
            P = proba(model, std(part))
            r = evaluate(P, score(P), part, t, new_tools)
            keep = ("flows", "false_positive_rate", "recall", "mean_tool_recall_known", "mean_tool_recall_held_out",
                    "fpr_interval_95_wilson")
            out[f"{split}/{v}"] = {k: r.get(k) for k in keep}
            if split == "test" and v == "normal":
                out[f"{split}/{v}"]["recall_by_tool"] = {k: round(x["recall"], 4) for k, x in r["recall_by_tool"].items()}
    return out


def headline(a: dict) -> dict:
    """The round 4 measures: shared-address view (mixed) for known/new tool recall, false alarms in every view."""
    return {"known_tool_recall_mixed": a["test/mixed"]["mean_tool_recall_known"],
            "new_tool_recall_mixed": a["test/mixed"]["mean_tool_recall_held_out"],
            "known_tool_recall_normal": a["test/normal"]["mean_tool_recall_known"],
            "new_tool_recall_normal": a["test/normal"]["mean_tool_recall_held_out"],
            "fpr_normal": a["test/normal"]["false_positive_rate"], "fpr_mixed": a["test/mixed"]["false_positive_rate"],
            "fpr_cold": a["test/cold"]["false_positive_rate"],
            "ctu27_fpr": a["external_test/normal"]["false_positive_rate"]}


def train_alone(node: Node, F: int, rounds: int, seed: int) -> TabularMLP:
    """Centralised / local-only baseline: one participant, the same optimiser and passes as FL."""
    model, _ = federated_training([node], F, C, node.X[:1], node.y[:1], rounds=rounds, method="fedavg",
                                  secure=False, seed=seed)
    return model


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--rounds", type=int, default=15)
    ap.add_argument("--seeds", type=int, nargs="+", default=[0, 1, 2])
    a = ap.parse_args()
    started = time.time()
    torch.set_num_threads(max(1, (os.cpu_count() or 2) - 1))
    data, manifest = load(os.path.expanduser(a.data))
    new_tools = {t for c in manifest["captures"] for t in c.get("held_out_tools", [])}
    tr = cap(data["train"])
    F = tr["X"].shape[1]
    site = np.array([site_of(c) for c in tr["capture"]])
    # federated standardisation: each site shares only n, sum and sum of squares
    stats = [(int((site == s).sum()), tr["X"][site == s].sum(0, dtype=np.float64),
              (tr["X"][site == s].astype(np.float64) ** 2).sum(0)) for s in SITES]
    n_all = sum(s[0] for s in stats)
    mu = sum(s[1] for s in stats) / n_all
    sd = np.sqrt(np.maximum(sum(s[2] for s in stats) / n_all - mu ** 2, 1e-6))
    std = lambda X: ((X - mu) / sd).astype(np.float32)  # noqa: E731
    nodes = [Node(s, std(tr["X"][site == s]), tr["y"][site == s]) for s in SITES]
    pooled = Node("pooled", std(tr["X"]), tr["y"])
    res: dict = {"dataset_id": manifest["dataset_id"], "rounds": a.rounds, "local_epochs": 2, "seeds": a.seeds,
                 "model": "TabularMLP 33-128-64-11 (research code), SGD lr 0.01 momentum 0.9, batch 128",
                 "new_test_tools": sorted(new_tools), "sites": {}}
    for s in SITES:
        m = site == s
        res["sites"][s] = {"captures": sorted(set(tr["capture"][m].tolist())), "flows": int(m.sum()),
                           "classes": {ATTACK_CLASSES[k]: int(v) for k, v in zip(*np.unique(tr["y"][m], return_counts=True))},
                           "attack_tools": sorted(set(tr["tool"][m & (tr["y"] != 0)].tolist()))}
    r4 = json.load(open("artifacts/experiments/round-4/results.json"))
    res["round4_gradient_boosting_reference"] = {k: headline(r4[k]["results"]) for k in ("chosen_model", "current_model")}

    runs: dict = {}

    def record(name: str, seed: int, model) -> None:
        full = assess(model, data, mu, sd, new_tools)
        runs.setdefault(name, {})[seed] = {"headline": headline(full), "detail": full}
        h = headline(full)
        print(f"{name:28} seed {seed}: known {h['known_tool_recall_mixed']:.3f} new {h['new_tool_recall_mixed']:.3f} "
              f"fpr n/m/c {h['fpr_normal']:.4f}/{h['fpr_mixed']:.4f}/{h['fpr_cold']:.4f} ctu27 {h['ctu27_fpr']:.4f} "
              f"[{time.time() - started:.0f}s]", flush=True)

    attacker = Node("attacker", nodes[0].X[: len(nodes[0].y) // 2], nodes[0].y[: len(nodes[0].y) // 2], malicious=True)
    secure_check = {}
    for seed in a.seeds:
        record("centralised", seed, train_alone(pooled, F, a.rounds, seed))
        for nd in nodes:
            record(f"local_only/{nd.name}", seed, train_alone(nd, F, a.rounds, seed))
        fed_s, _ = federated_training(nodes, F, C, nodes[0].X[:1], nodes[0].y[:1], rounds=a.rounds, secure=True, seed=seed)
        record("fedavg_secure_agg", seed, fed_s)
        fed_p, _ = federated_training(nodes, F, C, nodes[0].X[:1], nodes[0].y[:1], rounds=a.rounds, secure=False, seed=seed)
        record("fedavg_plain", seed, fed_p)
        secure_check[seed] = {"max_abs_param_difference_masked_vs_plain": float((flat(fed_s) - flat(fed_p)).abs().max())}
        record("robust_clean", seed, federated_training(nodes, F, C, nodes[0].X[:1], nodes[0].y[:1], rounds=a.rounds,
                                                        method="robust", secure=False, seed=seed)[0])
        for method in ("fedavg", "robust", "median", "trimmed_mean"):
            m, _ = federated_training(nodes + [attacker], F, C, nodes[0].X[:1], nodes[0].y[:1], rounds=a.rounds,
                                      method=method, secure=False, seed=seed)
            record(f"poisoned/{method}", seed, m)

    # X25519 pairwise masks on real first-round updates
    torch.manual_seed(0)
    g = TabularMLP(F, C)
    ups = [local_train(g, nd, C, seed=k).double().numpy() for k, nd in enumerate(nodes)]
    parts = [secure_agg.Participant(nd.name) for nd in nodes]
    peers = {p.node_id: p.pk for p in parts}
    masked = [p.masked_update(u, peers) for p, u in zip(parts, ups)]
    agg = secure_agg.aggregate_masked(masked)
    cos = [float(np.dot(m, u) / (np.linalg.norm(m) * np.linalg.norm(u))) for m, u in zip(masked, ups)]
    secure_check["x25519_pairwise_masks"] = {
        "parameters": int(ups[0].shape[0]),
        "max_abs_error_of_sum": float(np.abs(agg - np.sum(ups, 0)).max()),
        "norm_true_sum": float(np.linalg.norm(np.sum(ups, 0))),
        "cosine_masked_vs_true_update_per_site": cos,
        "norm_ratio_masked_to_true_per_site": [float(np.linalg.norm(m) / np.linalg.norm(u)) for m, u in zip(masked, ups)]}
    res["secure_aggregation"] = secure_check

    summary = {}
    for name, by_seed in runs.items():
        hs = [v["headline"] for v in by_seed.values()]
        summary[name] = {k: {"mean": float(np.mean([h[k] for h in hs])), "min": float(np.min([h[k] for h in hs])),
                             "max": float(np.max([h[k] for h in hs]))} for k in hs[0]}
    res["summary_over_seeds"] = summary
    res["runs"] = {k: {str(s): v for s, v in by.items()} for k, by in runs.items()}
    res["seconds"] = round(time.time() - started, 1)
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w") as f:
        json.dump(res, f, indent=1, default=float)
    print(json.dumps(res["secure_aggregation"], indent=1))
    print("wrote", a.out, res["seconds"], "s")


if __name__ == "__main__":
    main()
