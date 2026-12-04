"""The proposal's five-model deep ensemble, for tabular flow features (no packet sequences).

Used by ``scripts/proposal_ml_benchmarks.py`` (UNSW-NB15, CIC-IDS2017) and ``scripts/proposal_ml_round4.py``
(CogniSecure's own round 4 dataset). It is research code: the shipped gateway does not load it.

The public CSVs and the round 4 dataset hold one row of statistics per flow, not the first packets of the
flow that ``ngfw/models/nets.py`` was written for. So each member reads the feature vector itself:

CNN          1-D convolutions over the standardised feature vector, read as a sequence of features
LSTM         bidirectional LSTM over the same sequence; each step is (value, learned feature embedding)
Transformer  FT-Transformer style: one token per feature (value x learned vector + feature bias), a [CLS]
             token, two self-attention layers
GNN          on the public CSVs (no IP addresses): a SIGN-style GraphSAGE over a k-nearest-neighbour graph
             whose neighbours are always *training* rows, so test rows never see each other or a label.
             On round 4: the existing E-GraphSAGE over the host graph (``ngfw/models/nets.py``).
Autoencoder  trained on benign training rows only; the reconstruction error is an anomaly score
Aggregation  a learned layer (multinomial logistic regression: one linear layer and a softmax) over the
             members' log-probabilities, fitted on a validation part that no member was trained on.
"""
from __future__ import annotations

import time

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from sklearn.linear_model import LogisticRegression

torch.set_num_threads(4)


def set_seed(seed: int) -> None:
    np.random.seed(seed)
    torch.manual_seed(seed)


class Head(nn.Module):
    def __init__(self, d: int, c: int):
        super().__init__()
        self.net = nn.Sequential(nn.Linear(d, 128), nn.GELU(), nn.Dropout(0.1), nn.Linear(128, c))

    def forward(self, x):
        return self.net(x)


class TabCNN(nn.Module):
    def __init__(self, n: int, c: int):
        super().__init__()
        self.conv = nn.Sequential(
            nn.Conv1d(1, 32, 3, padding=1), nn.BatchNorm1d(32), nn.GELU(),
            nn.Conv1d(32, 64, 3, padding=1), nn.BatchNorm1d(64), nn.GELU(), nn.MaxPool1d(2),
            nn.Conv1d(64, 64, 3, padding=1), nn.BatchNorm1d(64), nn.GELU())
        self.head = Head(128 + n, c)

    def forward(self, x):
        z = self.conv(x[:, None, :])
        return self.head(torch.cat([z.mean(-1), z.amax(-1), x], 1))


class TabLSTM(nn.Module):
    def __init__(self, n: int, c: int, hidden: int = 48):
        super().__init__()
        self.emb = nn.Parameter(torch.randn(n, 8) * 0.1)
        self.lstm = nn.LSTM(9, hidden, num_layers=1, batch_first=True, bidirectional=True)
        self.head = Head(2 * hidden, c)

    def forward(self, x):
        seq = torch.cat([x[..., None], self.emb.expand(len(x), -1, -1)], -1)
        out, _ = self.lstm(seq)
        return self.head(out.mean(1))


class TabTransformer(nn.Module):
    def __init__(self, n: int, c: int, d: int = 32, heads: int = 4, layers: int = 2):
        super().__init__()
        self.w = nn.Parameter(torch.randn(n, d) * 0.1)
        self.b = nn.Parameter(torch.zeros(n, d))
        self.cls = nn.Parameter(torch.zeros(1, 1, d))
        enc = nn.TransformerEncoderLayer(d, heads, 64, 0.1, batch_first=True, activation="gelu")
        self.enc = nn.TransformerEncoder(enc, layers, enable_nested_tensor=False)
        self.head = Head(d, c)

    def forward(self, x):
        tok = x[..., None] * self.w + self.b
        z = self.enc(torch.cat([self.cls.expand(len(x), -1, -1), tok], 1))
        return self.head(z[:, 0])


class SIGNGraph(nn.Module):
    """Input: [x, A x, A^2 x] (A = mean over k nearest training rows). One transform per hop, then a head."""

    def __init__(self, n: int, c: int, hops: int = 3, d: int = 64):
        super().__init__()
        self.n, self.hops = n, hops
        self.proj = nn.ModuleList([nn.Sequential(nn.Linear(n, d), nn.GELU()) for _ in range(hops)])
        self.head = Head(hops * d, c)

    def forward(self, x):
        parts = x.split(self.n, 1)
        return self.head(torch.cat([p(h) for p, h in zip(self.proj, parts)], 1))


class AE(nn.Module):
    def __init__(self, n: int, k: int = 8):
        super().__init__()
        self.enc = nn.Sequential(nn.Linear(n, 64), nn.GELU(), nn.Linear(64, 24), nn.GELU(), nn.Linear(24, k))
        self.dec = nn.Sequential(nn.Linear(k, 24), nn.GELU(), nn.Linear(24, 64), nn.GELU(), nn.Linear(64, n))

    def forward(self, x):
        return self.dec(self.enc(x))

    @torch.no_grad()
    def score(self, x):
        return ((self.forward(x) - x) ** 2).clamp(max=4.0).mean(1)


def class_weights(y: np.ndarray, c: int) -> torch.Tensor:
    n = np.bincount(y, minlength=c).astype(float)
    return torch.tensor(np.where(n > 0, (n.sum() / (c * np.maximum(n, 1))) ** 0.5, 0.0), dtype=torch.float32)


@torch.no_grad()
def proba(model: nn.Module, X: np.ndarray, batch: int = 4096) -> np.ndarray:
    model.eval()
    return np.concatenate([F.softmax(model(torch.from_numpy(X[i:i + batch])), -1).numpy()
                           for i in range(0, len(X), batch)])


def fit_net(model: nn.Module, X, y, Xv, yv, c: int, epochs: int, batch: int = 512, lr: float = 2e-3,
            name: str = "", log=print) -> dict:
    """Class-weighted cross-entropy, AdamW, cosine schedule; keeps the epoch with the best validation
    macro recall (the validation part is carved from the training set, never the test set)."""
    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, epochs)
    w, Xt, yt = class_weights(y, c), torch.from_numpy(X), torch.from_numpy(y)
    best, state, t0, hist = -1.0, None, time.time(), []
    present = np.unique(yv)
    for ep in range(epochs):
        model.train()
        perm = torch.randperm(len(yt))
        for i in range(0, len(perm), batch):
            b = perm[i:i + batch]
            loss = F.cross_entropy(model(Xt[b]), yt[b], weight=w, label_smoothing=0.01)
            opt.zero_grad()
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), 5.0)
            opt.step()
        sched.step()
        pred = proba(model, Xv).argmax(1)
        mrec = float(np.mean([(pred[yv == k] == k).mean() for k in present]))
        hist.append(round(mrec, 4))
        if mrec > best:
            best, state = mrec, {k: v.clone() for k, v in model.state_dict().items()}
        log(f"    [{name}] epoch {ep + 1}/{epochs} val macro recall {mrec:.4f} ({time.time() - t0:.0f}s)")
    model.load_state_dict(state)
    return {"val_macro_recall_by_epoch": hist, "best_val_macro_recall": best, "seconds": round(time.time() - t0, 1)}


def fit_ae(Xb: np.ndarray, epochs: int = 20, batch: int = 512, seed: int = 0) -> tuple[AE, float]:
    set_seed(seed)
    ae = AE(Xb.shape[1])
    opt = torch.optim.Adam(ae.parameters(), lr=2e-3)
    Xt = torch.from_numpy(Xb)
    for _ in range(epochs):
        ae.train()
        perm = torch.randperm(len(Xt))
        for i in range(0, len(perm), batch):
            xb = Xt[perm[i:i + batch]]
            loss = F.mse_loss(ae(xb + 0.05 * torch.randn_like(xb)), xb)
            opt.zero_grad()
            loss.backward()
            opt.step()
    ae.eval()
    p99 = float(np.percentile(ae_score(ae, Xb), 99))
    return ae, p99


def ae_score(ae: AE, X: np.ndarray, batch: int = 8192) -> np.ndarray:
    return np.concatenate([ae.score(torch.from_numpy(X[i:i + batch])).numpy() for i in range(0, len(X), batch)])


# ---------------------------------------------------------------- kNN graph (training rows only)
class KNNGraph:
    """Neighbours of any row are its k nearest rows in a fixed bank of training rows (Euclidean distance
    on standardised features). A training row is never its own neighbour."""

    def __init__(self, bank: np.ndarray, k: int = 10):
        self.bank, self.k = torch.from_numpy(bank), k
        self.bank_sq = (self.bank ** 2).sum(1)
        self.bank_hop1 = None

    def neighbours(self, X: np.ndarray, self_idx: np.ndarray | None = None, batch: int = 4096) -> np.ndarray:
        """k nearest bank rows. ``self_idx[i]`` is row i's own position in the bank (or -1); it is skipped."""
        out = []
        for i in range(0, len(X), batch):
            q = torch.from_numpy(X[i:i + batch])
            d = (q ** 2).sum(1, keepdim=True) - 2 * q @ self.bank.T + self.bank_sq
            idx = d.topk(self.k + 1, largest=False).indices.numpy()
            if self_idx is None:
                out.append(idx[:, :self.k])
                continue
            me = self_idx[i:i + batch, None]
            keep = idx != me
            keep[keep.sum(1) > self.k, self.k] = False     # self not found: drop the (k+1)-th
            out.append(idx[keep].reshape(len(idx), self.k))
        return np.concatenate(out)

    def features(self, X: np.ndarray, self_idx: np.ndarray | None = None) -> np.ndarray:
        """[x, mean of neighbours' x, mean of neighbours' (mean of their neighbours' x)]."""
        B = self.bank.numpy()
        if self.bank_hop1 is None:
            self.bank_hop1 = B[self.neighbours(B, np.arange(len(B)))].mean(1)
        nb = self.neighbours(X, self_idx)
        return np.concatenate([X, B[nb].mean(1), self.bank_hop1[nb].mean(1)], 1).astype(np.float32)


# ---------------------------------------------------------------- the learned aggregation layer
def stack_inputs(P: dict[str, np.ndarray], ae_ratio: np.ndarray) -> np.ndarray:
    cols = [np.log(np.clip(P[k], 1e-6, 1)) for k in ("cnn", "lstm", "transformer", "gnn")]
    cols.append(np.log1p(ae_ratio)[:, None])
    return np.concatenate(cols, 1)


def fit_aggregator(Z: np.ndarray, y: np.ndarray, seed: int = 0) -> LogisticRegression:
    return LogisticRegression(max_iter=5000, C=1.0, random_state=seed).fit(Z, y)
