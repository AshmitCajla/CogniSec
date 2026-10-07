"""Training loops for every member of the detection ensemble."""
from __future__ import annotations

import logging
import time

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

from .nets import EGraphSAGE, FlowAutoencoder, build_graph

log = logging.getLogger("ngfw.train")


def set_seed(seed: int) -> None:
    np.random.seed(seed)
    torch.manual_seed(seed)


def class_weights(y: np.ndarray, n_classes: int) -> torch.Tensor:
    counts = np.bincount(y, minlength=n_classes).astype(float)
    w = np.where(counts > 0, (counts.sum() / (n_classes * np.maximum(counts, 1))) ** 0.5, 0.0)
    return torch.tensor(w, dtype=torch.float32)


def train_classifier(model: nn.Module, S: np.ndarray, X: np.ndarray, y: np.ndarray, n_classes: int,
                     S_va: np.ndarray | None = None, X_va: np.ndarray | None = None, y_va: np.ndarray | None = None,
                     epochs: int = 12, batch: int = 256, lr: float = 2e-3, tab_only: bool = False,
                     name: str = "model") -> dict:
    """Generic mini-batch trainer with class-weighted CE, cosine LR and best-val checkpointing."""
    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=epochs)
    w = class_weights(y, n_classes)
    St, Xt, yt = torch.tensor(S), torch.tensor(X), torch.tensor(y)
    best, best_state, hist = -1.0, None, []
    t0 = time.time()
    for ep in range(epochs):
        model.train()
        perm = torch.randperm(len(yt))
        tot = 0.0
        for i in range(0, len(perm), batch):
            b = perm[i:i + batch]
            logits = model(Xt[b]) if tab_only else model(St[b], Xt[b])
            loss = F.cross_entropy(logits, yt[b], weight=w, label_smoothing=0.02)
            opt.zero_grad()
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), 5.0)
            opt.step()
            tot += loss.item() * len(b)
        sched.step()
        acc = None
        if y_va is not None:
            p = predict_proba(model, S_va, X_va, tab_only=tab_only)
            acc = float((p.argmax(1) == y_va).mean())
            if acc > best:
                best, best_state = acc, {k: v.clone() for k, v in model.state_dict().items()}
        hist.append({"epoch": ep + 1, "loss": tot / len(yt), "val_acc": acc})
        log.info("[%s] epoch %d loss=%.4f val_acc=%s", name, ep + 1, tot / len(yt), acc)
    if best_state is not None:
        model.load_state_dict(best_state)
    return {"history": hist, "best_val_acc": best, "train_seconds": round(time.time() - t0, 1)}


@torch.no_grad()
def predict_proba(model: nn.Module, S: np.ndarray, X: np.ndarray, batch: int = 2048, tab_only: bool = False) -> np.ndarray:
    model.eval()
    out = []
    for i in range(0, len(X), batch):
        xb = torch.from_numpy(X[i:i + batch])
        logits = model(xb) if tab_only else model(torch.from_numpy(S[i:i + batch]), xb)
        out.append(F.softmax(logits, -1).numpy())
    return np.concatenate(out) if out else np.zeros((0, 1))


def train_autoencoder(X_benign: np.ndarray, n_tab: int, epochs: int = 25, batch: int = 256) -> tuple[FlowAutoencoder, dict]:
    ae = FlowAutoencoder(n_tab)
    opt = torch.optim.Adam(ae.parameters(), lr=2e-3)
    Xt = torch.from_numpy(X_benign)
    for ep in range(epochs):
        ae.train()
        perm = torch.randperm(len(Xt))
        for i in range(0, len(perm), batch):
            xb = Xt[perm[i:i + batch]]
            noisy = xb + 0.05 * torch.randn_like(xb)  # denoising AE generalises better
            loss = F.mse_loss(ae(noisy), xb)
            opt.zero_grad()
            loss.backward()
            opt.step()
    ae.eval()
    scores = ae.score(Xt).numpy()
    return ae, {"benign_p50": float(np.percentile(scores, 50)), "benign_p99": float(np.percentile(scores, 99))}


# ---- graph ------------------------------------------------------------------------

def graph_windows(n: int, window: int, rng: np.random.Generator) -> list[np.ndarray]:
    idx = rng.permutation(n)
    return [idx[i:i + window] for i in range(0, n, window)]


def train_gnn(X: np.ndarray, src_ips, dst_ips, y: np.ndarray, n_classes: int, X_va=None, src_va=None, dst_va=None,
              y_va=None, epochs: int = 15, window: int = 512, seed: int = 0) -> tuple[EGraphSAGE, dict]:
    rng = np.random.default_rng(seed)
    model = EGraphSAGE(X.shape[1], n_classes)
    opt = torch.optim.AdamW(model.parameters(), lr=3e-3, weight_decay=1e-4)
    w = class_weights(y, n_classes)
    src_ips, dst_ips = np.asarray(src_ips), np.asarray(dst_ips)
    best, best_state, t0 = -1.0, None, time.time()
    for ep in range(epochs):
        model.train()
        for win in graph_windows(len(y), window, rng):
            s, d, n = build_graph(src_ips[win], dst_ips[win])
            logits = model(torch.from_numpy(X[win]), s, d, n)
            loss = F.cross_entropy(logits, torch.from_numpy(y[win]), weight=w, label_smoothing=0.02)
            opt.zero_grad()
            loss.backward()
            opt.step()
        if y_va is not None:
            p = gnn_predict(model, X_va, src_va, dst_va, window=window)
            acc = float((p.argmax(1) == y_va).mean())
            if acc > best:
                best, best_state = acc, {k: v.clone() for k, v in model.state_dict().items()}
            log.info("[gnn] epoch %d val_acc=%.4f", ep + 1, acc)
    if best_state:
        model.load_state_dict(best_state)
    return model, {"best_val_acc": best, "train_seconds": round(time.time() - t0, 1)}


@torch.no_grad()
def gnn_predict(model: EGraphSAGE, X: np.ndarray, src_ips, dst_ips, window: int = 512) -> np.ndarray:
    """Predict in contiguous windows (at inference the window is the recent-flow buffer)."""
    model.eval()
    src_ips, dst_ips = np.asarray(src_ips), np.asarray(dst_ips)
    out = []
    for i in range(0, len(X), window):
        sl = slice(i, i + window)
        s, d, n = build_graph(src_ips[sl], dst_ips[sl])
        out.append(F.softmax(model(torch.from_numpy(X[sl]), s, d, n), -1).numpy())
    return np.concatenate(out)
