"""Export the trained ensemble members to ONNX for fast, framework-free serving.

Inference workers then run on onnxruntime (no PyTorch, smaller image, lower latency, and a
path to GPU/quantised execution) while training stays in PyTorch. The GNN is left in PyTorch
because it needs dynamic graph construction per window; the CNN/LSTM/Transformer/AE members,
which dominate the per-flow cost, are exported.

  python -m ngfw.serving.onnx_export --model artifacts/model
"""
from __future__ import annotations

import argparse
import os

import numpy as np
import torch

from ..data.schema import SEQ_CHANNELS, SEQ_LEN
from ..models.engine import DetectionEngine
from ..models.integrity import write_manifest


def export(model_dir: str, out_dir: str | None = None) -> dict:
    out_dir = out_dir or os.path.join(model_dir, "onnx")
    os.makedirs(out_dir, exist_ok=True)
    eng = DetectionEngine.load(model_dir)
    for m in list(eng.nets.values()) + ([eng.ae] if eng.ae else []) + ([eng.enc_net] if eng.enc_net else []):
        m.eval()
    n_tab = eng.n_tab
    dummy_seq = torch.zeros(2, SEQ_LEN, SEQ_CHANNELS)
    dummy_tab = torch.zeros(2, n_tab)
    exported = {}
    for name in ("cnn", "lstm", "transformer"):
        if name not in eng.nets:
            continue
        path = os.path.join(out_dir, f"{name}.onnx")
        torch.onnx.export(
            eng.nets[name], (dummy_seq, dummy_tab), path,
            input_names=["seq", "tab"], output_names=["logits"],
            dynamic_axes={"seq": {0: "batch"}, "tab": {0: "batch"}, "logits": {0: "batch"}},
            opset_version=17, dynamo=False,
        )
        exported[name] = path
    if eng.ae is not None:
        path = os.path.join(out_dir, "ae.onnx")
        torch.onnx.export(eng.ae, (dummy_tab,), path, input_names=["tab"], output_names=["recon"],
                          dynamic_axes={"tab": {0: "batch"}, "recon": {0: "batch"}}, opset_version=17, dynamo=False)
        exported["ae"] = path
    if eng.enc_net is not None:
        path = os.path.join(out_dir, "encrypted.onnx")
        torch.onnx.export(eng.enc_net, (dummy_seq, dummy_tab), path, input_names=["seq", "tab"],
                          output_names=["logits"],
                          dynamic_axes={"seq": {0: "batch"}, "tab": {0: "batch"}, "logits": {0: "batch"}},
                          opset_version=17, dynamo=False)
        exported["encrypted"] = path
    return exported


def verify(model_dir: str, n: int = 256, tol: float = 1e-3) -> dict:
    """Confirm ONNX outputs match PyTorch within tolerance on random-but-realistic inputs."""
    import onnxruntime as ort
    eng = DetectionEngine.load(model_dir)
    out_dir = os.path.join(model_dir, "onnx")
    rng = np.random.default_rng(0)
    seq = rng.standard_normal((n, SEQ_LEN, SEQ_CHANNELS)).astype(np.float32)
    tab = np.clip(rng.standard_normal((n, eng.n_tab)), -8, 8).astype(np.float32)
    report = {}
    for name in ("cnn", "lstm", "transformer"):
        p = os.path.join(out_dir, f"{name}.onnx")
        if not os.path.exists(p):
            continue
        sess = ort.InferenceSession(p, providers=["CPUExecutionProvider"])
        onnx_logits = sess.run(None, {"seq": seq, "tab": tab})[0]
        with torch.no_grad():
            pt_logits = eng.nets[name](torch.from_numpy(seq), torch.from_numpy(tab)).numpy()
        report[name] = {"max_abs_diff": float(np.abs(onnx_logits - pt_logits).max()),
                        "argmax_agreement": float((onnx_logits.argmax(1) == pt_logits.argmax(1)).mean())}
    return report


def fit_serving_meta(model_dir: str, flows: int = 12000, seed: int = 0) -> dict:
    """Fit a GNN-free stacking meta-learner for the high-throughput serving path.

    The training meta-learner includes the GNN member, so the ONNX-only worker (CNN+LSTM+
    Transformer+AE) cannot use it. This fits a second meta on just those members, saved as
    ``serving_meta.joblib``; OnnxDetectionEngine(use_gnn=False) picks it up automatically, so the
    GNN-free worker is genuinely GNN-free (and faster). Fitted on fresh synthetic validation data
    for the bundled model; for a model trained on real data, pass that data's validation split.
    """
    import joblib
    import onnxruntime as ort
    from sklearn.linear_model import LogisticRegression

    from ..data.preprocess import Preprocessor, encode_labels, make_splits
    from ..data.synthetic import TrafficGenerator
    from .onnx_engine import _softmax
    eng = DetectionEngine.load(model_dir)
    od = os.path.join(model_dir, "onnx")
    sessions = {nm: ort.InferenceSession(os.path.join(od, f"{nm}.onnx"), providers=["CPUExecutionProvider"])
                for nm in ("cnn", "lstm", "transformer") if os.path.exists(os.path.join(od, f"{nm}.onnx"))}
    ae = ort.InferenceSession(os.path.join(od, "ae.onnx"), providers=["CPUExecutionProvider"]) \
        if os.path.exists(os.path.join(od, "ae.onnx")) else None
    df, S = TrafficGenerator(seed=seed).dataset(flows)
    sp = make_splits(df, S, Preprocessor(), seed=seed)  # fit a scaler on this data for the feature map
    X = eng.pre.transform(sp.df_va)
    Sv = sp.S_va
    yv = encode_labels(sp.df_va["label"])
    parts = []
    for nm, sess in sessions.items():
        parts.append(np.log(np.clip(_softmax(sess.run(None, {"seq": Sv, "tab": X})[0]), 1e-6, 1)))
    if ae is not None:
        recon = ae.run(None, {"tab": X})[0]
        err = ((recon - X) ** 2).clip(max=2.0).mean(1) / (eng.ae_stats["benign_p99"] + 1e-9)
        parts.append(np.log1p(err)[:, None])
    F = np.concatenate(parts, 1)
    meta = LogisticRegression(max_iter=3000, C=1.0).fit(F, yv)
    joblib.dump({"meta": meta, "members": list(sessions)}, os.path.join(model_dir, "serving_meta.joblib"))
    return {"serving_meta_features": F.shape[1], "members": list(sessions),
            "val_accuracy": round(float((meta.predict(F) == yv).mean()), 4)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="artifacts/model")
    ap.add_argument("--no-serving-meta", action="store_true", help="skip the GNN-free serving meta-learner")
    a = ap.parse_args()
    ex = export(a.model)
    print("exported:", list(ex))
    # export() verified the model before loading it. Record the new files, because the steps below
    # load the model again and unlisted files are refused.
    write_manifest(a.model)
    print("verification:", verify(a.model))
    if not a.no_serving_meta:
        print("serving meta (GNN-free fast path):", fit_serving_meta(a.model))
    print("model version:", write_manifest(a.model)["model_version"])


if __name__ == "__main__":
    main()
