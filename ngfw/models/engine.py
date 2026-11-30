"""DetectionEngine: trains, persists and serves the hybrid AI ensemble.

    flow ─┬─ CNN ────────┐
          ├─ LSTM ───────┤
          ├─ Transformer ┼─► stacking meta-learner ─► class + confidence
          ├─ E-GraphSAGE ┤            ▲
          └─ Autoencoder ┘ (anomaly score, also a zero-day "ANOMALY" override)
    encrypted flows ─► EncryptedNet (benign / C2 / exfil / malware, no decryption)
"""
from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import asdict, dataclass, field

import joblib
import numpy as np
import pandas as pd
import torch
from sklearn.linear_model import LogisticRegression

from ..data.preprocess import Preprocessor, Splits
from ..data.schema import ATTACK_CLASSES, ENC_MAP, ENCRYPTED_CLASSES, SEQ_CHANNELS, SEQ_LEN, TABULAR_FEATURES
from .integrity import verify_model, write_manifest
from .nets import CNNNet, EGraphSAGE, EncryptedNet, FlowAutoencoder, LSTMNet, TransformerNet
from .training import gnn_predict, predict_proba, set_seed, train_autoencoder, train_classifier, train_gnn

log = logging.getLogger("ngfw.engine")

SEQ_MEMBERS = {"cnn": CNNNet, "lstm": LSTMNet, "transformer": TransformerNet}
ALL_MEMBERS = ["cnn", "lstm", "transformer", "gnn", "ae"]


@dataclass
class Detection:
    flow_id: str
    label: str
    confidence: float
    threat_score: float  # 1 - P(benign), in [0, 1]
    anomaly_score: float  # AE reconstruction error / benign p99 (>1 = unusual)
    is_anomaly: bool
    probs: dict[str, float]
    members: dict[str, str] = field(default_factory=dict)  # per-model top label
    encrypted_verdict: str | None = None
    encrypted_confidence: float | None = None
    latency_ms: float = 0.0

    def to_dict(self) -> dict:
        return asdict(self)


class DetectionEngine:
    def __init__(self, members: list[str] | None = None):
        self.members = members or list(ALL_MEMBERS)
        self.pre: Preprocessor | None = None
        self.nets: dict[str, torch.nn.Module] = {}
        self.ae: FlowAutoencoder | None = None
        self.ae_stats: dict = {}
        self.meta: LogisticRegression | None = None
        self.enc_net: EncryptedNet | None = None
        self.threshold = 0.5
        self.metrics: dict = {}
        self.manifest: dict = {}
        n = len(TABULAR_FEATURES)
        self.n_tab = n

    @property
    def anomaly_ratio(self) -> float:
        """Zero-day sensitivity: AE error (x benign p99) above which a 'benign' flow becomes ANOMALY.
        Override with env NGFW_ANOMALY_RATIO (lower = catches more unknown attacks, more false positives)."""
        env = os.getenv("NGFW_ANOMALY_RATIO")
        return float(env) if env else float(self.ae_stats.get("anomaly_ratio", 3.0))

    # ------------------------------------------------------------------ features
    def _member_features(self, S: np.ndarray, X: np.ndarray, src, dst, gnn_override: np.ndarray | None = None
                         ) -> tuple[np.ndarray, dict[str, np.ndarray]]:
        probs: dict[str, np.ndarray] = {}
        for name, net in self.nets.items():
            if name == "gnn":
                probs[name] = (np.broadcast_to(gnn_override, (len(X), gnn_override.shape[-1])).copy()
                               if gnn_override is not None else gnn_predict(net, X, src, dst))
            else:
                probs[name] = predict_proba(net, S, X)
        parts = [np.log(np.clip(p, 1e-6, 1)) for p in probs.values()]
        if self.ae is not None:
            ae = self.ae.score(torch.from_numpy(X)).numpy() / (self.ae_stats["benign_p99"] + 1e-9)
            probs["ae"] = ae
            parts.append(np.log1p(ae)[:, None])
        return np.concatenate(parts, 1), probs

    def _meta_proba(self, Fm: np.ndarray) -> np.ndarray:
        """Meta-learner probabilities expanded to all classes (a class absent from training -> 0)."""
        P = np.zeros((len(Fm), len(ATTACK_CLASSES)))
        P[:, self.meta.classes_] = self.meta.predict_proba(Fm)
        return P

    # ------------------------------------------------------------------ training
    @classmethod
    def train(cls, sp: Splits, pre: Preprocessor, members: list[str] | None = None, epochs: int = 12,
              seed: int = 0) -> "DetectionEngine":
        set_seed(seed)
        eng = cls(members)
        eng.pre = pre
        C = len(ATTACK_CLASSES)
        n_tab = sp.X_tr.shape[1]
        eng.n_tab = n_tab
        report: dict = {"members": {}}
        for name in eng.members:
            if name in SEQ_MEMBERS:
                net = SEQ_MEMBERS[name](n_tab, C)
                report["members"][name] = train_classifier(net, sp.S_tr, sp.X_tr, sp.y_tr, C, sp.S_va, sp.X_va, sp.y_va,
                                                           epochs=epochs, name=name)
                eng.nets[name] = net
            elif name == "gnn":
                Xg, yg, dg = getattr(sp, "gnn_train", (sp.X_tr, sp.y_tr, sp.df_tr))
                net, info = train_gnn(Xg, dg["src_ip"], dg["dst_ip"], yg, C, sp.X_va,
                                      sp.df_va["src_ip"], sp.df_va["dst_ip"], sp.y_va, epochs=epochs + 3, seed=seed)
                eng.nets[name] = net
                report["members"][name] = info
            elif name == "ae":
                eng.ae, eng.ae_stats = train_autoencoder(sp.X_tr[sp.y_tr == 0], n_tab)
                report["members"]["ae"] = eng.ae_stats
        # stacking meta-learner fitted on the *validation* split (members never saw it)
        F_va, _ = eng._member_features(sp.S_va, sp.X_va, sp.df_va["src_ip"], sp.df_va["dst_ip"])
        # (no class re-weighting here: the validation split has the realistic class prior, which keeps
        #  the meta-learner calibrated and the false-positive rate low)
        eng.meta = LogisticRegression(max_iter=3000, C=1.0).fit(F_va, sp.y_va)
        # alert threshold on the threat score: keep validation benign FPR <= 0.2 %
        p_va = eng._meta_proba(F_va)
        threat = 1 - p_va[:, 0]
        benign = threat[sp.y_va == 0]
        eng.threshold = float(np.clip(np.quantile(benign, 0.998), 0.5, 0.95)) if len(benign) else 0.5
        # zero-day "ANOMALY" override threshold (AE error as a multiple of the benign p99).
        # Calibrated on validation flows labelled benign *and* scored benign by the ensemble, which
        # removes mislabeled attacks (real datasets have label noise) from the reference set.
        if eng.ae is not None:
            clean = (sp.y_va == 0) & (threat < eng.threshold)
            ae_va = eng.ae.score(torch.from_numpy(sp.X_va[clean])).numpy() / (eng.ae_stats["benign_p99"] + 1e-9)
            eng.ae_stats["anomaly_ratio"] = float(np.clip(1.5 * np.percentile(ae_va, 99.5), 1.5, 5.0))
        # encrypted-traffic classifier (only encrypted sessions, 4 classes)
        eng.enc_net, report["encrypted"] = cls._train_encrypted(sp, n_tab, epochs)
        eng.metrics = report
        return eng

    @staticmethod
    def _enc_subset(df: pd.DataFrame, S, X):
        # (uses the un-balanced split; SMOTE rows have no dataframe context)
        m = (df["is_encrypted"].to_numpy() > 0) & df["label"].isin(list(ENC_MAP)).to_numpy()
        y = df.loc[m, "label"].map(lambda c: ENCRYPTED_CLASSES.index(ENC_MAP[c])).to_numpy(dtype=np.int64)
        return S[m], X[m], y

    @classmethod
    def _train_encrypted(cls, sp: Splits, n_tab: int, epochs: int):
        Xg, _, dg = getattr(sp, "gnn_train", (sp.X_tr, sp.y_tr, sp.df_tr))
        Sg = getattr(sp, "S_tr_raw", sp.S_tr)
        S, X, y = cls._enc_subset(dg, Sg, Xg)
        Sv, Xv, yv = cls._enc_subset(sp.df_va, sp.S_va, sp.X_va)
        if len(np.unique(y)) < 2:
            return None, {"skipped": "no encrypted traffic in dataset"}
        net = EncryptedNet(n_tab, len(ENCRYPTED_CLASSES))
        info = train_classifier(net, S, X, y, len(ENCRYPTED_CLASSES), Sv, Xv, yv, epochs=epochs, name="encrypted")
        return net, info

    # ------------------------------------------------------------------ inference
    def predict(self, df: pd.DataFrame, seqs: np.ndarray | None = None) -> list[Detection]:
        t0 = time.perf_counter()
        if len(df) == 0:
            return []
        X = self.pre.transform(df)
        S = seqs if seqs is not None else np.zeros((len(df), SEQ_LEN, SEQ_CHANNELS), np.float32)
        src = df.get("src_ip", pd.Series(["?"] * len(df))).astype(str).to_numpy()
        dst = df.get("dst_ip", pd.Series(["?"] * len(df))).astype(str).to_numpy()
        Fm, member_probs = self._member_features(S, X, src, dst)
        P = self._meta_proba(Fm)
        enc_p = None
        enc_mask = df.get("is_encrypted", pd.Series(np.zeros(len(df)))).to_numpy() > 0
        if self.enc_net is not None and enc_mask.any():
            enc_p = np.zeros((len(df), len(ENCRYPTED_CLASSES)))
            enc_p[enc_mask] = predict_proba(self.enc_net, S[enc_mask], X[enc_mask])
        per_flow_ms = (time.perf_counter() - t0) * 1000 / len(df)
        ae = member_probs.get("ae", np.zeros(len(df)))
        out = []
        for i in range(len(df)):
            k = int(P[i].argmax())
            threat = float(1 - P[i, 0])
            if k != 0 and threat < self.threshold:  # below the calibrated alert threshold
                k = 0
            # benign by the classifiers, but far off the learned benign manifold -> possible zero-day
            anomaly = bool(k == 0 and ae[i] > self.anomaly_ratio)
            det = Detection(
                flow_id=str(df.iloc[i].get("flow_id", i)),
                label="ANOMALY" if anomaly else ATTACK_CLASSES[k],
                confidence=float(P[i, k]),
                threat_score=max(threat, min(0.99, float(ae[i]) / (2 * self.anomaly_ratio)))
                if anomaly else threat,
                anomaly_score=float(ae[i]),
                is_anomaly=anomaly,
                probs={c: round(float(P[i, j]), 4) for j, c in enumerate(ATTACK_CLASSES)},
                members={m: ATTACK_CLASSES[int(p[i].argmax())] for m, p in member_probs.items() if m != "ae"},
                latency_ms=round(per_flow_ms, 3),
            )
            if enc_p is not None and enc_mask[i]:
                j = int(enc_p[i].argmax())
                det.encrypted_verdict, det.encrypted_confidence = ENCRYPTED_CLASSES[j], float(enc_p[i, j])
            out.append(det)
        return out

    def predict_proba_matrix(self, X: np.ndarray, S: np.ndarray, src, dst, gnn_override: np.ndarray | None = None
                             ) -> np.ndarray:
        """Raw ensemble probabilities for already-transformed inputs (used by XAI / evaluation)."""
        Fm, _ = self._member_features(S, X, src, dst, gnn_override)
        return self._meta_proba(Fm)

    # ------------------------------------------------------------------ persistence
    def save(self, path: str) -> None:
        os.makedirs(path, exist_ok=True)
        self.pre.save(os.path.join(path, "preprocessor.joblib"))
        for name, net in self.nets.items():
            torch.save(net.state_dict(), os.path.join(path, f"{name}.pt"))
        if self.ae is not None:
            torch.save(self.ae.state_dict(), os.path.join(path, "ae.pt"))
        if self.enc_net is not None:
            torch.save(self.enc_net.state_dict(), os.path.join(path, "encrypted.pt"))
        joblib.dump({"meta": self.meta, "threshold": self.threshold, "ae_stats": self.ae_stats,
                     "members": self.members, "n_tab": self.n_tab}, os.path.join(path, "ensemble.joblib"))
        with open(os.path.join(path, "training_report.json"), "w") as f:
            json.dump(self.metrics, f, indent=2, default=float)
        self.manifest = write_manifest(path)

    @classmethod
    def load(cls, path: str) -> "DetectionEngine":
        manifest = verify_model(path)       # before any file is unpickled
        d = joblib.load(os.path.join(path, "ensemble.joblib"))
        eng = cls(d["members"])
        eng.pre = Preprocessor.load(os.path.join(path, "preprocessor.joblib"))
        eng.meta, eng.threshold, eng.ae_stats, eng.n_tab = d["meta"], d["threshold"], d["ae_stats"], d["n_tab"]
        C = len(ATTACK_CLASSES)
        for name in eng.members:
            if name in SEQ_MEMBERS:
                net = SEQ_MEMBERS[name](eng.n_tab, C)
            elif name == "gnn":
                net = EGraphSAGE(eng.n_tab, C)
            else:
                continue
            net.load_state_dict(torch.load(os.path.join(path, f"{name}.pt"), weights_only=True))
            net.eval()
            eng.nets[name] = net
        if "ae" in eng.members:
            eng.ae = FlowAutoencoder(eng.n_tab)
            eng.ae.load_state_dict(torch.load(os.path.join(path, "ae.pt"), weights_only=True))
            eng.ae.eval()
        enc_path = os.path.join(path, "encrypted.pt")
        if os.path.exists(enc_path):
            eng.enc_net = EncryptedNet(eng.n_tab, len(ENCRYPTED_CLASSES))
            eng.enc_net.load_state_dict(torch.load(enc_path, weights_only=True))
            eng.enc_net.eval()
        rep = os.path.join(path, "training_report.json")
        if os.path.exists(rep):
            with open(rep) as f:
                eng.metrics = json.load(f)
        eng.manifest = manifest
        if eng.pre.features != TABULAR_FEATURES or eng.n_tab != len(TABULAR_FEATURES):
            raise ValueError("the model's features do not match this version's feature schema")
        return eng
