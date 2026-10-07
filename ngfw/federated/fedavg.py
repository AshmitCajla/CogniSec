"""Federated learning for collaborative threat intelligence ("Global Threat Mesh").

Organisations (e.g. a bank, a hospital, a ministry) each run a CogniSecure node. They
train on their own traffic and only share *model updates*, never flows (GDPR / DPDP Act
data locality). Three protections are implemented:

* Secure aggregation - pairwise additive masks (Bonawitz et al., CCS 2017, simplified):
  node i adds  sum_j>i m_ij - sum_j<i m_ji  to its update. The masks cancel in the sum, so
  the server learns only the aggregate, never an individual organisation's update.
* Poisoning resistance - ``robust``: clipping to the median update norm + a direction
  filter that drops updates whose cosine similarity to the coordinate-wise median is low
  (in the spirit of FLTrust / Krum). Also available: trimmed mean, median. Robust rules
  need the individual updates, so they run on a trusted aggregator (or inside a TEE);
  with pure secure aggregation use norm clipping + differential privacy.
* Optional differential privacy - Gaussian noise on the clipped aggregate.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass

import numpy as np
import torch
import torch.nn.functional as F

from ..models.nets import TabularMLP


def flat(model: torch.nn.Module) -> torch.Tensor:
    return torch.cat([p.data.view(-1) for p in model.parameters()])


def load_flat(model: torch.nn.Module, vec: torch.Tensor) -> None:
    i = 0
    for p in model.parameters():
        n = p.numel()
        p.data.copy_(vec[i:i + n].view_as(p))
        i += n


@dataclass
class Node:
    name: str
    X: np.ndarray
    y: np.ndarray
    malicious: bool = False  # simulates a compromised participant (label-flipping + boosting)


def local_train(global_model: torch.nn.Module, node: Node, n_classes: int, epochs: int = 2, lr: float = 0.01,
                batch: int = 128, seed: int = 0) -> torch.Tensor:
    torch.manual_seed(seed)
    m = copy.deepcopy(global_model)
    opt = torch.optim.SGD(m.parameters(), lr=lr, momentum=0.9)
    X, y = torch.from_numpy(node.X), torch.from_numpy(node.y)
    if node.malicious:  # poisoning: teach the model that attacks are benign
        y = torch.zeros_like(y)
    for _ in range(epochs):
        perm = torch.randperm(len(y))
        for i in range(0, len(perm), batch):
            b = perm[i:i + batch]
            loss = F.cross_entropy(m(X[b]), y[b])
            opt.zero_grad()
            loss.backward()
            opt.step()
    delta = flat(m) - flat(global_model)
    if node.malicious:
        delta = delta * 5.0  # model-replacement boosting
    return delta


def mask_updates(updates: list[torch.Tensor], seed: int) -> list[torch.Tensor]:
    """Pairwise additive masking; sum(masked) == sum(updates) up to float error."""
    n = len(updates)
    masked = [u.clone() for u in updates]
    for i in range(n):
        for j in range(i + 1, n):
            g = torch.Generator().manual_seed(seed * 1_000_003 + i * 1009 + j)  # stands in for a DH-agreed seed
            m = torch.randn(updates[0].shape, generator=g) * 10.0
            masked[i] += m
            masked[j] -= m
    return masked


def aggregate(updates: list[torch.Tensor], weights: list[float], method: str = "fedavg", clip: float | None = None,
              trim: int = 1, dp_sigma: float = 0.0) -> torch.Tensor:
    if method == "robust":
        # 1) adaptive clipping to the median update norm (neutralises boosted updates)
        norms = torch.stack([u.norm() for u in updates])
        c = float(norms.median()) if clip is None else clip
        updates = [u * min(1.0, c / (float(n) + 1e-12)) for u, n in zip(updates, norms)]
        # 2) direction filter: drop updates pointing away from the coordinate-wise median
        med = torch.stack(updates).median(0).values
        cos = [float(F.cosine_similarity(u, med, dim=0)) for u in updates]
        keep = [i for i, cs in enumerate(cos) if cs > 0.1] or list(range(len(updates)))
        U = torch.stack([updates[i] for i in keep])
        agg = U.mean(0)
        if dp_sigma > 0:
            agg = agg + torch.randn_like(agg) * dp_sigma * c / len(keep)
        return agg
    if clip is not None:
        updates = [u * min(1.0, clip / (u.norm().item() + 1e-12)) for u in updates]
    U = torch.stack(updates)
    if method == "trimmed_mean" and len(updates) > 2 * trim:
        s, _ = torch.sort(U, dim=0)
        agg = s[trim:len(updates) - trim].mean(0)
    elif method == "median":
        agg = U.median(0).values
    else:
        w = torch.tensor(weights, dtype=torch.float32)
        agg = (U * (w / w.sum())[:, None]).sum(0)
    if dp_sigma > 0:
        agg = agg + torch.randn_like(agg) * dp_sigma * (clip or 1.0) / len(updates)
    return agg


def evaluate(model: torch.nn.Module, X: np.ndarray, y: np.ndarray) -> dict:
    with torch.no_grad():
        pred = model(torch.from_numpy(X)).argmax(1).numpy()
    attack = y != 0
    return {"accuracy": round(float((pred == y).mean()), 4),
            "detection_rate": round(float((pred[attack] != 0).mean()) if attack.any() else 0.0, 4),
            "false_positive_rate": round(float((pred[~attack] != 0).mean()) if (~attack).any() else 0.0, 4)}


def federated_training(nodes: list[Node], n_features: int, n_classes: int, X_test: np.ndarray, y_test: np.ndarray,
                       rounds: int = 15, method: str = "fedavg", secure: bool = True, clip: float | None = None,
                       dp_sigma: float = 0.0, seed: int = 0, verbose: bool = False) -> tuple[TabularMLP, list[dict]]:
    torch.manual_seed(seed)
    model = TabularMLP(n_features, n_classes)
    hist = []
    for r in range(rounds):
        ups = [local_train(model, nd, n_classes, seed=seed + r * 31 + k) for k, nd in enumerate(nodes)]
        # a malicious participant also lies about its dataset size to maximise its FedAvg weight
        w = [len(nd.y) for nd in nodes]
        w = [max(w) * 2 if nd.malicious else wi for nd, wi in zip(nodes, w)]
        if secure and method == "fedavg" and clip is None:
            # server only ever sees masked updates; weighted sum computed from pre-weighted masked vectors
            tot = sum(w)
            masked = mask_updates([u * (wi / tot) for u, wi in zip(ups, w)], seed=seed + r)
            agg = torch.stack(masked).sum(0)
        else:
            agg = aggregate(ups, w, method=method, clip=clip, dp_sigma=dp_sigma)
        load_flat(model, flat(model) + agg)
        m = evaluate(model, X_test, y_test)
        m["round"] = r + 1
        hist.append(m)
        if verbose:
            print(f"[fl:{method}] round {r + 1}: {m}")
    return model, hist


def non_iid_split(X: np.ndarray, y: np.ndarray, names: list[str], alpha: float = 0.5, seed: int = 0) -> list[Node]:
    """Dirichlet(alpha) label skew - each organisation sees a different attack mix."""
    rng = np.random.default_rng(seed)
    parts: list[list[int]] = [[] for _ in names]
    for c in np.unique(y):
        idx = rng.permutation(np.where(y == c)[0])
        p = rng.dirichlet([alpha] * len(names))
        cuts = (np.cumsum(p) * len(idx)).astype(int)[:-1]
        for k, chunk in enumerate(np.split(idx, cuts)):
            parts[k].extend(chunk.tolist())
    return [Node(n, X[np.array(ix)], y[np.array(ix)]) for n, ix in zip(names, parts)]
