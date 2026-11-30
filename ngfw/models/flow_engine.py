"""Serve the flow model: one small classifier over the live feature contract.

Chosen by the experiments in docs/EXPERIMENTAL_METHODOLOGY.md. Unlike the older ensemble it uses
only features that our sensors really measure, through the same :class:`FeatureBuilder` as
training. It can name only the attacks it was trained on, and gives no anomaly score.
"""
from __future__ import annotations

import json
import os
import threading
import time

import joblib
import numpy as np
import pandas as pd
from threadpoolctl import threadpool_limits

from ..data.features import FEATURES, VERSION, FeatureBuilder, transform
from ..data.schema import ATTACK_CLASSES
from .engine import Detection
from .integrity import verify_model, write_manifest

DESCRIBE = {
    "ctx_flows_10s": "connections from this source in the last 10 s", "ctx_flows_60s": "connections from this source in the last 60 s",
    "ctx_hosts_60s": "different servers contacted in the last 60 s", "ctx_ports_60s": "different ports contacted in the last 60 s",
    "ctx_failed_ratio": "share of this source's recent connections that failed",
    "ctx_same_target": "recent connections to the same service", "ctx_dns_names": "different DNS names asked for recently",
    "ctx_same_target_data": "data sent per recent connection to this service",
    "fwd_data_bytes": "data sent by the client", "bwd_data_bytes": "data sent by the server",
    "outcome_refused": "connection refused", "outcome_unanswered": "connection not answered",
    "outcome_half_open": "handshake never finished", "outcome_empty": "connected without sending data",
    "outcome_established": "connection established", "duration_ms": "how long the connection lasted",
    "dns_name_len": "length of the DNS name", "dns_name_entropy": "randomness of the DNS name",
}


class FlowEngine:
    SUPPORTED = ("logistic_regression", "gradient_boosting", "random_forest")
    kind = "flow"
    anomaly_ratio = None

    def __init__(self, name, model, scaler, calibrator, threshold: float, reference, metrics: dict):
        if name not in self.SUPPORTED:
            raise ValueError(f"unsupported model {name!r}")
        self.name, self.model, self.scaler, self.calibrator = name, model, scaler, calibrator
        self.threshold = float(threshold)
        if not 0 < self.threshold <= 1.0001:
            raise ValueError("the alert threshold must be between 0 and 1")
        self.reference = np.asarray(reference, np.float32)      # typical benign values, for explanations
        if self.reference.shape != (len(FEATURES),):
            raise ValueError("the model's features do not match this version's live features")
        self.metrics, self.members, self.manifest = metrics, [name], {}
        self.builder = FeatureBuilder()
        self.lock = threading.Lock()
        self.trained_classes = [ATTACK_CLASSES[int(c)] for c in model.classes_]
        if hasattr(model, "n_jobs"):
            model.n_jobs = 1        # small live batches: starting threads costs more than it saves

    # ------------------------------------------------------------------ features
    def observe(self, df: pd.DataFrame) -> np.ndarray:
        """Features for every reported flow, in order. Call once per flow, including flows that will
        not be scored, because they are context for later ones (as in training)."""
        rows = []
        with self.lock:
            for r in df.to_dict("records"):
                # Flows in one batch can have different fields, and the table fills the gaps with NaN.
                # Drop those, so "not reported" is handled as in a batch of one.
                r = {k: v for k, v in r.items() if v == v}
                q = r.get("dns_query")
                rows.append(self.builder.build(str(r["src_ip"]), str(r["dst_ip"]), int(r.get("dst_port") or 0),
                                               float(r.get("ts") or time.time()), r, r.get("outcome"),
                                               q if isinstance(q, str) else None))
        return transform(np.array(rows).reshape(len(rows), len(FEATURES)))

    def score_matrix(self, X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """(class probabilities, calibrated attack score) for already transformed features."""
        Z = X if self.scaler is None else np.clip(self.scaler.transform(X), -8, 8).astype(np.float32)
        P = np.zeros((len(X), len(ATTACK_CLASSES)))
        # One thread. Otherwise each thread that calls this starts its own group of threads, and they
        # all compete for the same cores. With eight clients, that made scoring several times slower.
        with threadpool_limits(limits=1):
            P[:, self.model.classes_.astype(int)] = self.model.predict_proba(Z)
        raw = 1 - P[:, 0]
        return P, np.clip(0.999 * self.calibrator.predict(raw) + 0.001 * raw, 0, 1)

    def predict(self, df: pd.DataFrame, seqs=None, X: np.ndarray | None = None) -> list[Detection]:
        if len(df) == 0:
            return []
        t0 = time.perf_counter()
        X = self.observe(df) if X is None else X
        P, score = self.score_matrix(X)
        ms = (time.perf_counter() - t0) * 1000 / len(df)
        out = []
        for i in range(len(df)):
            attack = score[i] >= self.threshold
            k = 1 + int(P[i, 1:].argmax()) if attack else 0
            # class probabilities that agree with the calibrated score
            rest = P[i, 1:].sum()
            probs = np.r_[1 - score[i], P[i, 1:] / rest * score[i] if rest > 0 else P[i, 1:]]
            out.append(Detection(
                flow_id=str(df.iloc[i].get("flow_id", i)), label=ATTACK_CLASSES[k],
                confidence=float(score[i] if attack else 1 - score[i]), threat_score=float(score[i]),
                anomaly_score=0.0, is_anomaly=False,
                probs={c: round(float(probs[j]), 4) for j, c in enumerate(ATTACK_CLASSES)},
                members={self.name: ATTACK_CLASSES[k]}, latency_ms=round(ms, 3)))
        return out

    # ------------------------------------------------------------------ explanation
    def explain_row(self, x: np.ndarray, label: str, top_k: int = 5) -> dict:
        """Which inputs mattered: replace each one with its typical benign value and rescore.

        This shows what changed the model's score. It does not prove why the traffic happened.
        """
        batch = np.repeat(x[None], len(FEATURES) + 1, axis=0)
        for j in range(len(FEATURES)):
            batch[j + 1, j] = self.reference[j]
        P, _ = self.score_matrix(batch)
        raw = np.clip(1 - P[:, 0], 1e-6, 1 - 1e-6)
        logit = np.log(raw / (1 - raw))
        contrib = logit[0] - logit[1:]
        factors = []
        for j in np.argsort(-np.abs(contrib))[:top_k]:
            f = FEATURES[j]
            factors.append({"feature": f, "description": DESCRIBE.get(f, f.replace("_", " ")), "value": round(float(x[j]), 4),
                            "z_score": None, "direction": "high" if x[j] > self.reference[j] else "low",
                            "contribution": round(float(contrib[j]), 4)})
        why = "; ".join(f"{f['description']} ({f['direction']} for normal traffic)" for f in factors
                        if f["contribution"] > 0.01) or "a combination of weak signals"
        return {"predicted": label, "probability": round(float(self.score_matrix(x[None])[1][0]), 4), "factors": factors,
                "rationale": f"Flagged as {label}, mainly because of: {why}.",
                "method": "each input replaced with its typical benign value; values are log-scaled"}

    # ------------------------------------------------------------------ persistence
    def save(self, path: str, baseline: np.ndarray | None = None) -> None:
        os.makedirs(path)       # never overwrites an existing model
        joblib.dump({"format": "cognisecure-flow-1", "feature_version": VERSION, "features": FEATURES, "name": self.name,
                     "model": self.model, "scaler": self.scaler, "calibrator": self.calibrator,
                     "threshold": self.threshold, "reference": self.reference},
                    os.path.join(path, "flow_model.joblib"), compress=3)
        with open(os.path.join(path, "training_report.json"), "w") as f:
            json.dump(self.metrics, f, indent=1, default=float)
        if baseline is not None:
            from ..mlops.drift import DriftBaseline
            DriftBaseline.fit(pd.DataFrame(baseline, columns=FEATURES), FEATURES).save(
                os.path.join(path, "drift_baseline.json"))
        self.manifest = write_manifest(path)

    @classmethod
    def load(cls, path: str) -> "FlowEngine":
        manifest = verify_model(path)       # before anything is unpickled
        d = joblib.load(os.path.join(path, "flow_model.joblib"))
        if d.get("format") != "cognisecure-flow-1" or d["features"] != FEATURES or d["feature_version"] != VERSION:
            raise ValueError("the model's features do not match this version's live features; retrain it")
        metrics = {}
        report = os.path.join(path, "training_report.json")
        if os.path.exists(report):
            with open(report) as f:
                metrics = json.load(f)
        eng = cls(d["name"], d["model"], d["scaler"], d["calibrator"], d["threshold"], d["reference"], metrics)
        eng.manifest = manifest
        return eng


def bundled_model() -> str:
    """``NGFW_MODEL_DIR``, or a bundled model chosen by ``NGFW_DETECTOR``.

    ``flow`` is for real traffic. ``ensemble`` is the v1 model: it suits only the simulator's
    synthetic traffic. ``auto`` uses the ensemble only when the simulator starts with the service.
    """
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    if os.getenv("NGFW_MODEL_DIR"):
        return os.environ["NGFW_MODEL_DIR"]
    kind = os.getenv("NGFW_DETECTOR", "auto")
    if kind not in ("auto", "flow", "ensemble"):
        raise ValueError(f"NGFW_DETECTOR must be auto, flow or ensemble, not {kind!r}")
    if kind == "auto":
        kind = "ensemble" if os.getenv("SIM_AUTOSTART", "0") == "1" else "flow"
    return os.path.join(root, "artifacts", "flow_model" if kind == "flow" else "model")


def load_engine(path: str):
    """Load whichever kind of model is in ``path``."""
    if os.path.exists(os.path.join(path, "flow_model.joblib")):
        return FlowEngine.load(path)
    from .engine import DetectionEngine
    return DetectionEngine.load(path)
