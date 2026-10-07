"""Explainable AI for every blocking decision.

Occlusion attribution (model-agnostic, works across the whole stacked ensemble): each
feature of the flow is reset to its training mean (0 after standardisation) and the drop
in probability of the predicted class is that feature's contribution. The packet sequence
is occluded as a single unit. All occlusions of one flow are evaluated as one batch, so an
explanation costs one extra forward pass per flagged flow.

The output is stored in the audit trail and shown to the analyst as plain language.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from ..data.schema import ATTACK_CLASSES, TABULAR_FEATURES

HUMAN = {
    "beacon_score": "highly periodic traffic (beaconing)",
    "ja3_rarity": "rare TLS client fingerprint (JA3)",
    "cert_self_signed": "self-signed certificate",
    "cert_validity_days": "certificate validity period",
    "sni_entropy": "random-looking server name (possible DGA)",
    "down_up_ratio": "download/upload ratio",
    "fwd_bytes": "bytes sent by the client",
    "bwd_bytes": "bytes returned by the server",
    "syn_cnt": "TCP SYN count",
    "rst_cnt": "TCP resets",
    "pkts_per_s": "packet rate",
    "bytes_per_s": "byte rate",
    "duration_ms": "flow duration",
    "dst_port_norm": "destination port",
    "dst_port_wellknown": "well-known destination port",
    "iat_mean_ms": "mean packet inter-arrival time",
    "iat_std_ms": "inter-arrival jitter",
    "iat_min_ms": "minimum packet inter-arrival time",
    "iat_max_ms": "maximum packet inter-arrival time",
    "pkt_len_mean": "mean packet size",
    "fwd_pkts": "packets sent by client",
    "bwd_pkts": "packets returned by server",
    "psh_cnt": "PSH-flagged packets",
    "handshake_ms": "handshake time",
    "__sequence__": "packet size/timing sequence",
    "__graph__": "host communication pattern",
}


def _gnn_probs(engine, X_ctx: np.ndarray, src, dst) -> np.ndarray:
    from ..models.training import gnn_predict
    return gnn_predict(engine.nets["gnn"], X_ctx, np.asarray(src), np.asarray(dst), window=max(1, len(X_ctx)))


def explain(engine, row: pd.DataFrame, seq: np.ndarray, target: str | None = None, top_k: int = 5,
            context: pd.DataFrame | None = None) -> dict:
    """Explain the ensemble's decision for one flow (``row`` has one line).

    ``context`` is the recent-flow window the flow was scored in (must contain the row as its
    last line); the graph member is evaluated on that window so its view matches the live
    decision, and the *graph context* itself is attributed by re-scoring the flow in isolation.
    """
    X = engine.pre.transform(row)  # (1, F)
    has_gnn = "gnn" in engine.nets
    g_ctx = g_iso = None
    if has_gnn:
        if context is not None and len(context) > 1:
            Xc = engine.pre.transform(context)
            g_ctx = _gnn_probs(engine, Xc, context["src_ip"].astype(str), context["dst_ip"].astype(str))[-1:]
        else:
            g_ctx = _gnn_probs(engine, X, [str(row.iloc[0].get("src_ip", "?"))], [str(row.iloc[0].get("dst_ip", "?"))])
        g_iso = _gnn_probs(engine, X, ["a"], ["b"])
    S = seq[None] if seq.ndim == 2 else seq
    feats = engine.pre.features
    n = len(feats)
    # batch: [original, occlude f_0..f_{n-1}, occlude sequence]
    Xb = np.repeat(X, n + 2, axis=0)
    Sb = np.repeat(S, n + 2, axis=0)
    for j in range(n):
        Xb[1 + j, j] = 0.0
    Sb[n + 1] = 0.0
    src = np.array([str(row.iloc[0].get("src_ip", "?"))] * (n + 2))
    dst = np.array([str(row.iloc[0].get("dst_ip", "?"))] * (n + 2))
    P = engine.predict_proba_matrix(Xb, Sb, src, dst, gnn_override=g_ctx)
    k = ATTACK_CLASSES.index(target) if target in ATTACK_CLASSES else int(P[0].argmax())
    base = P[0, k]
    # contribution in log-probability space (stays informative when the ensemble is saturated)
    contrib = np.log(base + 1e-9) - np.log(P[1:, k] + 1e-9)  # >0 => pushed towards predicted class
    names = feats + ["__sequence__"]
    if has_gnn:
        P_iso = engine.predict_proba_matrix(X, S, src[:1], dst[:1], gnn_override=g_iso)
        contrib = np.append(contrib, np.log(base + 1e-9) - np.log(P_iso[0, k] + 1e-9))
        names = names + ["__graph__"]
    raw = row.reindex(columns=TABULAR_FEATURES, fill_value=0.0).iloc[0]
    order = np.argsort(-np.abs(contrib))[:top_k]
    factors = []
    for j in order:
        f = names[j]
        factors.append({
            "feature": f,
            "description": HUMAN.get(f, f.replace("_", " ")),
            "value": None if f.startswith("__") else round(float(raw.get(f, 0.0)), 4),
            "z_score": None if f.startswith("__") else round(float(X[0, j]), 2),
            "contribution": round(float(contrib[j]), 4),
        })
    label = ATTACK_CLASSES[k]
    pos = [f for f in factors if f["contribution"] > 0][:3]
    if label == "BENIGN":
        text = "Traffic matches learned benign behaviour."
    else:
        why = "; ".join(
            f"{f['description']}" + ("" if f["z_score"] is None else f" ({'high' if f['z_score'] > 0 else 'low'}, z={f['z_score']})")
            for f in pos) or "combined weak signals"
        text = f"Classified as {label} (p={base:.2f}) mainly because of: {why}."
    return {"predicted": label, "probability": round(float(base), 4), "factors": factors, "rationale": text,
            "method": "occlusion attribution over stacked ensemble"}


def global_importance(engine, X: np.ndarray, S: np.ndarray, y: np.ndarray, src, dst, n_repeats: int = 2,
                      seed: int = 0) -> list[dict]:
    """Permutation importance of the full ensemble on a held-out set (for the report)."""
    rng = np.random.default_rng(seed)
    base = (engine.predict_proba_matrix(X, S, src, dst).argmax(1) == y).mean()
    res = []
    for j, f in enumerate(engine.pre.features):
        drops = []
        for _ in range(n_repeats):
            Xp = X.copy()
            Xp[:, j] = rng.permutation(Xp[:, j])
            drops.append(base - (engine.predict_proba_matrix(Xp, S, src, dst).argmax(1) == y).mean())
        res.append({"feature": f, "importance": float(np.mean(drops))})
    return sorted(res, key=lambda d: -d["importance"])
