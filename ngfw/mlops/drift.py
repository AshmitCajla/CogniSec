"""Concept-drift detection and a model registry with shadow evaluation.

Real traffic drifts away from the training distribution (new apps, new attacks, seasonal
patterns), and a model that was accurate at deploy time silently decays. This module:

* stores a feature baseline (quantile bins) captured from the training set;
* computes the Population Stability Index (PSI) of live traffic against that baseline per
  feature - PSI > 0.2 on several features is the standard "retrain" signal;
* tracks the live benign fraction and alert rate, whose sudden change also flags drift;
* provides a model registry (versioned model dirs + metadata) and a shadow-mode comparator
  so a candidate model runs alongside production and its disagreement is measured before it is
  ever allowed to block.
"""
from __future__ import annotations

import json
import os
import time
from collections import deque

import numpy as np

from ..data.schema import TABULAR_FEATURES


def psi(expected_bins: list[float], actual: np.ndarray, edges: np.ndarray) -> float:
    a_counts, _ = np.histogram(actual, bins=edges)
    a = a_counts / max(1, a_counts.sum())
    e = np.array(expected_bins)
    a = np.clip(a, 1e-4, None)
    e = np.clip(e, 1e-4, None)
    return float(np.sum((a - e) * np.log(a / e)))


class DriftBaseline:
    """Per-feature histogram baseline captured from training data."""

    def __init__(self, edges: dict[str, list[float]], expected: dict[str, list[float]], features: list[str]):
        self.edges = {k: np.array(v) for k, v in edges.items()}
        self.expected = expected
        self.features = features

    @classmethod
    def fit(cls, df, features: list[str] | None = None, bins: int = 10) -> "DriftBaseline":
        features = features or [f for f in TABULAR_FEATURES if f in df.columns]
        edges, expected = {}, {}
        for f in features:
            x = df[f].to_numpy(dtype=float)
            e = np.unique(np.quantile(x, np.linspace(0, 1, bins + 1)))
            if len(e) < 3:
                e = np.linspace(x.min() - 1e-6, x.max() + 1e-6, 3)
            counts, _ = np.histogram(x, bins=e)
            edges[f] = e.tolist()
            expected[f] = (counts / max(1, counts.sum())).tolist()
        return cls(edges, expected, features)

    def score(self, df) -> dict[str, float]:
        return {f: psi(self.expected[f], df[f].to_numpy(dtype=float), self.edges[f])
                for f in self.features if f in df.columns}

    def save(self, path: str) -> None:
        json.dump({"edges": {k: v.tolist() for k, v in self.edges.items()}, "expected": self.expected,
                   "features": self.features}, open(path, "w"))

    @classmethod
    def load(cls, path: str) -> "DriftBaseline":
        d = json.load(open(path))
        return cls(d["edges"], d["expected"], d["features"])


class DriftMonitor:
    def __init__(self, baseline: DriftBaseline, window: int = 5000, psi_alert: float = 0.2):
        self.baseline = baseline
        self.buf: deque = deque(maxlen=window)
        self.psi_alert = psi_alert
        self.last: dict[str, float] = {}

    def observe(self, rows: list[dict]) -> None:
        self.buf.extend(rows)

    def evaluate(self) -> dict:
        if len(self.buf) < 500:
            return {"ready": False, "n": len(self.buf)}
        import pandas as pd
        df = pd.DataFrame(list(self.buf))
        self.last = self.baseline.score(df)
        drifted = {f: round(v, 3) for f, v in self.last.items() if v > self.psi_alert}
        return {"ready": True, "n": len(df), "psi": {f: round(v, 3) for f, v in self.last.items()},
                "drifted_features": drifted, "retrain_recommended": len(drifted) >= 3,
                "worst": sorted(self.last.items(), key=lambda kv: -kv[1])[:5]}


class ModelRegistry:
    """Filesystem-backed model registry: versioned dirs + a pointer to the production version."""

    def __init__(self, root: str = "artifacts/registry"):
        self.root = root
        os.makedirs(root, exist_ok=True)

    def register(self, model_dir: str, version: str, metrics: dict, notes: str = "") -> dict:
        import shutil
        dst = os.path.join(self.root, version)
        if os.path.abspath(model_dir) != os.path.abspath(dst):
            shutil.copytree(model_dir, dst, dirs_exist_ok=True)
        meta = {"version": version, "created": time.time(), "metrics": metrics, "notes": notes, "status": "candidate"}
        json.dump(meta, open(os.path.join(dst, "registry.json"), "w"), indent=2, default=float)
        return meta

    def list(self) -> list[dict]:
        out = []
        for v in sorted(os.listdir(self.root)):
            p = os.path.join(self.root, v, "registry.json")
            if os.path.exists(p):
                out.append(json.load(open(p)))
        return out

    def promote(self, version: str) -> None:
        for m in self.list():
            m["status"] = "production" if m["version"] == version else "archived"
            json.dump(m, open(os.path.join(self.root, m["version"], "registry.json"), "w"), indent=2, default=float)
        with open(os.path.join(self.root, "PRODUCTION"), "w") as f:
            f.write(version)

    def production(self) -> str | None:
        p = os.path.join(self.root, "PRODUCTION")
        return open(p).read().strip() if os.path.exists(p) else None


class ShadowComparator:
    """Runs a candidate engine alongside production and measures disagreement (no enforcement)."""

    def __init__(self, production, candidate):
        self.prod = production
        self.cand = candidate
        self.n = 0
        self.disagree = 0
        self.cand_more_alerts = 0
        self.prod_more_alerts = 0
        self.confusion: dict[str, int] = {}

    def observe(self, df, seqs) -> None:
        pd_ = self.prod.predict(df, seqs)
        cd = self.cand.predict(df, seqs)
        for a, b in zip(pd_, cd):
            self.n += 1
            if a.label != b.label:
                self.disagree += 1
                self.confusion[f"{a.label}->{b.label}"] = self.confusion.get(f"{a.label}->{b.label}", 0) + 1
                a_alert, b_alert = a.label != "BENIGN", b.label != "BENIGN"
                if b_alert and not a_alert:
                    self.cand_more_alerts += 1
                elif a_alert and not b_alert:
                    self.prod_more_alerts += 1

    def report(self) -> dict:
        return {"compared": self.n, "disagreement_rate": round(self.disagree / max(1, self.n), 4),
                "candidate_extra_alerts": self.cand_more_alerts, "candidate_missed_vs_prod": self.prod_more_alerts,
                "top_disagreements": sorted(self.confusion.items(), key=lambda kv: -kv[1])[:10]}
