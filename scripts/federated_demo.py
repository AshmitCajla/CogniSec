"""Federated learning experiment across three organisations (non-IID) with and without a
poisoning participant. Prints/saves a comparison table for the report.

  python -m scripts.federated_demo --rounds 15
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402
import torch  # noqa: E402

from ngfw.data.preprocess import Preprocessor, make_splits  # noqa: E402
from ngfw.data.schema import ATTACK_CLASSES  # noqa: E402
from ngfw.data.synthetic import TrafficGenerator  # noqa: E402
from ngfw.federated.fedavg import Node, evaluate, federated_training, non_iid_split  # noqa: E402
from ngfw.models.nets import TabularMLP  # noqa: E402
from ngfw.models.training import train_classifier  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--flows", type=int, default=20000)
    ap.add_argument("--rounds", type=int, default=15)
    ap.add_argument("--out", default="artifacts/federated_report.json")
    ap.add_argument("--seed", type=int, default=3)
    a = ap.parse_args()
    df, S = TrafficGenerator(seed=a.seed).dataset(a.flows)
    sp = make_splits(df, S, Preprocessor(), seed=a.seed)
    C, F = len(ATTACK_CLASSES), sp.X_tr.shape[1]
    orgs = ["bank", "hospital", "ministry"]
    nodes = non_iid_split(sp.X_tr, sp.y_tr, orgs, alpha=0.4, seed=a.seed)
    res: dict = {"nodes": {n.name: np.bincount(n.y, minlength=C).tolist() for n in nodes}, "classes": ATTACK_CLASSES}

    # upper bound: centralised training (what FL tries to match without pooling data)
    torch.manual_seed(a.seed)
    central = TabularMLP(F, C)
    train_classifier(central, sp.S_tr, sp.X_tr, sp.y_tr, C, epochs=8, tab_only=True, name="central")
    res["centralised"] = evaluate(central, sp.X_te, sp.y_te)
    # lower bound: each org alone
    res["local_only"] = {}
    for n in nodes:
        torch.manual_seed(a.seed)
        m = TabularMLP(F, C)
        train_classifier(m, np.zeros((len(n.y), 1, 1), np.float32), n.X, n.y, C, epochs=8, tab_only=True, name=n.name)
        res["local_only"][n.name] = evaluate(m, sp.X_te, sp.y_te)
    _, h = federated_training(nodes, F, C, sp.X_te, sp.y_te, rounds=a.rounds, secure=True, seed=a.seed)
    res["fedavg_secure_agg"] = h[-1] | {"curve": [x["accuracy"] for x in h]}

    # add a 4th, compromised participant
    poisoned = nodes + [Node("attacker", nodes[0].X[: len(nodes[0].y) // 2], nodes[0].y[: len(nodes[0].y) // 2],
                             malicious=True)]
    _, h = federated_training(poisoned, F, C, sp.X_te, sp.y_te, rounds=a.rounds, method="fedavg", secure=False, seed=a.seed)
    res["fedavg_poisoned"] = h[-1]
    _, h = federated_training(poisoned, F, C, sp.X_te, sp.y_te, rounds=a.rounds, method="robust", secure=False,
                              seed=a.seed)
    res["robust_agg_poisoned"] = h[-1]
    _, h = federated_training(nodes, F, C, sp.X_te, sp.y_te, rounds=a.rounds, method="robust", secure=False,
                              seed=a.seed)
    res["robust_agg_clean"] = h[-1]
    _, h = federated_training(nodes, F, C, sp.X_te, sp.y_te, rounds=a.rounds, method="fedavg", clip=1.0,
                              dp_sigma=0.05, secure=False, seed=a.seed)
    res["fedavg_dp"] = h[-1]
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w") as f:
        json.dump(res, f, indent=2)
    print(json.dumps({k: v for k, v in res.items() if k not in ("nodes", "classes")}, indent=2))


if __name__ == "__main__":
    main()
