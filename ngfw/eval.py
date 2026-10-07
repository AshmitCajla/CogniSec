"""Evaluation metrics used in the report: accuracy, macro-F1, FPR, detection rate,
per-class P/R/F1, confusion matrix, per-member accuracy, latency, encrypted-traffic metrics."""
from __future__ import annotations

import time

import numpy as np
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix, f1_score

from .data.schema import ATTACK_CLASSES, ENC_MAP, ENCRYPTED_CLASSES
from .models.training import gnn_predict, predict_proba


def evaluate_engine(eng, X: np.ndarray, S: np.ndarray, y: np.ndarray, df: pd.DataFrame) -> dict:
    src, dst = df["src_ip"].astype(str).to_numpy(), df["dst_ip"].astype(str).to_numpy()
    t0 = time.perf_counter()
    P = eng.predict_proba_matrix(X, S, src, dst)
    latency = (time.perf_counter() - t0) * 1000 / max(1, len(y))
    pred = P.argmax(1)
    pred[(pred != 0) & ((1 - P[:, 0]) < eng.threshold)] = 0  # same alert rule as in production
    labels = list(range(len(ATTACK_CLASSES)))
    benign, attack = y == 0, y != 0
    rep = {
        "accuracy": round(float((pred == y).mean()), 4),
        "macro_f1": round(float(f1_score(y, pred, average="macro", labels=labels, zero_division=0)), 4),
        "false_positive_rate": round(float((pred[benign] != 0).mean()) if benign.any() else 0.0, 4),
        "detection_rate": round(float((pred[attack] != 0).mean()) if attack.any() else 0.0, 4),
        "latency_ms_per_flow": round(latency, 4),
        "per_class": classification_report(y, pred, labels=labels, target_names=ATTACK_CLASSES, output_dict=True,
                                           zero_division=0),
        "confusion_matrix": confusion_matrix(y, pred, labels=labels).tolist(),
        "classes": ATTACK_CLASSES,
        "member_accuracy": {},
    }
    for name, net in eng.nets.items():
        p = gnn_predict(net, X, src, dst) if name == "gnn" else predict_proba(net, S, X)
        rep["member_accuracy"][name] = round(float((p.argmax(1) == y).mean()), 4)
    rep["member_accuracy"]["ensemble"] = rep["accuracy"]
    if eng.enc_net is not None:
        m = (df["is_encrypted"].to_numpy() > 0) & df["label"].isin(list(ENC_MAP)).to_numpy()
        if m.any():
            ye = df.loc[m, "label"].map(lambda c: ENCRYPTED_CLASSES.index(ENC_MAP[c])).to_numpy()
            pe = predict_proba(eng.enc_net, S[m], X[m]).argmax(1)
            rep["encrypted"] = {
                "accuracy": round(float((pe == ye).mean()), 4),
                "per_class": classification_report(ye, pe, labels=list(range(len(ENCRYPTED_CLASSES))),
                                                   target_names=ENCRYPTED_CLASSES, output_dict=True, zero_division=0),
            }
    return rep
