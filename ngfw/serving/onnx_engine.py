"""ONNX-backed detection engine: a drop-in for DetectionEngine.predict on the serving path.

Loads the exported CNN/LSTM/Transformer/AE from onnxruntime and reuses the trained
stacking meta-learner, threshold and preprocessor from the PyTorch model directory. The GNN
still runs in PyTorch (dynamic per-window graph); everything else is framework-free and fast.

This keeps one source of truth for the model (the training artifacts) while letting workers
run without PyTorch when the GNN is disabled (``--no-gnn``), which is the common high-throughput
configuration.
"""
from __future__ import annotations

import os

import numpy as np
import onnxruntime as ort

from ..data.schema import ATTACK_CLASSES, ENCRYPTED_CLASSES, SEQ_CHANNELS, SEQ_LEN
from ..models.engine import Detection, DetectionEngine


def _softmax(z: np.ndarray) -> np.ndarray:
    z = z - z.max(1, keepdims=True)
    e = np.exp(z)
    return e / e.sum(1, keepdims=True)


class OnnxDetectionEngine:
    def __init__(self, model_dir: str, use_gnn: bool = False, providers: list[str] | None = None):
        self.dir = model_dir
        base = DetectionEngine.load(model_dir)
        self.pre = base.pre
        self.meta = base.meta
        self.threshold = base.threshold
        self.ae_stats = base.ae_stats
        self.members = base.members
        self.metrics = base.metrics
        self.manifest = base.manifest
        self.engine_ref = base  # for GNN + anomaly_ratio property + explanations
        prov = providers or ["CPUExecutionProvider"]
        od = os.path.join(model_dir, "onnx")
        self.sessions = {n: ort.InferenceSession(os.path.join(od, f"{n}.onnx"), providers=prov)
                         for n in ("cnn", "lstm", "transformer") if os.path.exists(os.path.join(od, f"{n}.onnx"))}
        self.ae = ort.InferenceSession(os.path.join(od, "ae.onnx"), providers=prov) \
            if os.path.exists(os.path.join(od, "ae.onnx")) else None
        self.enc = ort.InferenceSession(os.path.join(od, "encrypted.onnx"), providers=prov) \
            if os.path.exists(os.path.join(od, "encrypted.onnx")) else None
        self.use_gnn = use_gnn and "gnn" in base.nets
        # When running GNN-free, prefer a serving meta-learner that was fitted on just the ONNX
        # members (written by onnx_export.fit_serving_meta) so no GNN forward pass is needed.
        serving_meta_path = os.path.join(model_dir, "serving_meta.joblib")
        if not self.use_gnn and os.path.exists(serving_meta_path):
            import joblib
            self.meta = joblib.load(serving_meta_path)["meta"]
        # Otherwise, if the (training) meta-learner needs the GNN member, enable the GNN so the
        # serving path is always correct regardless of the flag.
        expected = getattr(self.meta, "n_features_in_", None)
        if expected is not None:
            n_classes = len(ATTACK_CLASSES)
            onnx_members = len(self.sessions) * n_classes + (1 if self.ae is not None else 0)
            if onnx_members != expected and "gnn" in base.nets and (onnx_members + n_classes) == expected:
                if not self.use_gnn:
                    import logging
                    logging.getLogger("ngfw.onnx").warning(
                        "no GNN-free serving meta found; enabling GNN on the serving path "
                        "(run onnx_export to fit a GNN-free meta for max throughput).")
                self.use_gnn = True

    @property
    def anomaly_ratio(self) -> float:
        return self.engine_ref.anomaly_ratio

    @property
    def nets(self) -> dict:
        """Members XAI should attribute separately: only the GNN, and only if it is in use."""
        return {"gnn": self.engine_ref.nets["gnn"]} if self.use_gnn else {}

    def predict_proba_matrix(self, X, S, src, dst, gnn_override=None):
        """Probabilities for prepared inputs, so explanations describe *this* model."""
        Fm, _ = self._features(S.astype(np.float32), X.astype(np.float32), src, dst, gnn_override)
        return self._meta_proba(Fm)

    def _features(self, S, X, src, dst, gnn_override=None):
        probs = {}
        for name, sess in self.sessions.items():
            probs[name] = _softmax(sess.run(None, {"seq": S, "tab": X})[0])
        if self.use_gnn:
            from ..models.training import gnn_predict
            probs["gnn"] = (np.broadcast_to(gnn_override, (len(X), gnn_override.shape[-1])).copy()
                            if gnn_override is not None
                            else gnn_predict(self.engine_ref.nets["gnn"], X, src, dst))
        parts = [np.log(np.clip(p, 1e-6, 1)) for p in probs.values()]
        if self.ae is not None:
            recon = self.ae.run(None, {"tab": X})[0]
            err = ((recon - X) ** 2).clip(max=2.0).mean(1)  # matches FlowAutoencoder.score ERR_CAP
            ae = err / (self.ae_stats["benign_p99"] + 1e-9)
            probs["ae"] = ae
            parts.append(np.log1p(ae)[:, None])
        return np.concatenate(parts, 1), probs

    def _meta_proba(self, Fm):
        P = np.zeros((len(Fm), len(ATTACK_CLASSES)))
        P[:, self.meta.classes_] = self.meta.predict_proba(Fm)
        return P

    def predict(self, df, seqs=None) -> list[Detection]:
        import time
        t0 = time.perf_counter()
        if len(df) == 0:
            return []
        X = self.pre.transform(df)
        S = seqs if seqs is not None else np.zeros((len(df), SEQ_LEN, SEQ_CHANNELS), np.float32)
        src = df.get("src_ip", "?").astype(str).to_numpy() if hasattr(df.get("src_ip", None), "astype") \
            else np.array(["?"] * len(df))
        dst = df.get("dst_ip", "?").astype(str).to_numpy() if hasattr(df.get("dst_ip", None), "astype") \
            else np.array(["?"] * len(df))
        Fm, member_probs = self._features(S, X, src, dst)
        P = self._meta_proba(Fm)
        ae = member_probs.get("ae", np.zeros(len(df)))
        enc_p, enc_mask = None, np.zeros(len(df), bool)
        if self.enc is not None and "is_encrypted" in df:
            enc_mask = df["is_encrypted"].to_numpy() > 0
            if enc_mask.any():
                enc_p = np.zeros((len(df), len(ENCRYPTED_CLASSES)))
                enc_p[enc_mask] = _softmax(self.enc.run(None, {"seq": S[enc_mask], "tab": X[enc_mask]})[0])
        per_flow_ms = (time.perf_counter() - t0) * 1000 / len(df)
        out = []
        for i in range(len(df)):
            k = int(P[i].argmax())
            threat = float(1 - P[i, 0])
            if k != 0 and threat < self.threshold:
                k = 0
            anomaly = bool(k == 0 and ae[i] > self.anomaly_ratio)
            out.append(Detection(
                flow_id=str(df.iloc[i].get("flow_id", i)),
                label="ANOMALY" if anomaly else ATTACK_CLASSES[k],
                confidence=float(P[i, k]), threat_score=threat if not anomaly else max(threat, min(0.99, float(ae[i]) / (2 * self.anomaly_ratio))),
                anomaly_score=float(ae[i]), is_anomaly=anomaly,
                probs={c: round(float(P[i, j]), 4) for j, c in enumerate(ATTACK_CLASSES)},
                members={m: ATTACK_CLASSES[int(p[i].argmax())] for m, p in member_probs.items() if m != "ae"},
                latency_ms=round(per_flow_ms, 3)))
            if enc_p is not None and enc_mask[i]:
                j = int(enc_p[i].argmax())
                out[-1].encrypted_verdict, out[-1].encrypted_confidence = ENCRYPTED_CLASSES[j], float(enc_p[i, j])
        return out
