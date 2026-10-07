"""Federated-learning coordinator over HTTPS with mutual TLS.

The server never sees raw data or unmasked updates. Per round it:
  1. collects each participant's public key and publishes the key directory;
  2. receives masked model updates (pairwise masks cancel in the sum);
  3. aggregates, applies norm clipping + optional DP noise, updates the global model;
  4. publishes the new global weights for the next round.

mTLS (both server and clients present certs signed by the federation CA) authenticates every
participant, so an outsider cannot join the aggregation. Run ``python -m ngfw.federated.certs``
first to mint the CA and per-node certs.
"""
from __future__ import annotations

import base64
import io
import os
import threading

import numpy as np
import uvicorn
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from ..models.nets import TabularMLP
from .fedavg import flat, load_flat
from .secure_agg import aggregate_masked


def _b64(a: np.ndarray) -> str:
    buf = io.BytesIO(); np.save(buf, a); return base64.b64encode(buf.getvalue()).decode()


def _unb64(s: str) -> np.ndarray:
    return np.load(io.BytesIO(base64.b64decode(s)))


class Register(BaseModel):
    node_id: str
    public_key: str  # base64
    n_samples: int


class Update(BaseModel):
    node_id: str
    round: int
    masked_update: str  # base64 npy


class FLServer:
    def __init__(self, n_features: int, n_classes: int, expected_nodes: int, rounds: int = 15,
                 clip: float = 3.0, dp_sigma: float = 0.0, seed: int = 0):
        import torch
        torch.manual_seed(seed)
        self.model = TabularMLP(n_features, n_classes)
        self.expected = expected_nodes
        self.rounds = rounds
        self.clip = clip
        self.dp_sigma = dp_sigma
        self.round = 0
        self.keys: dict[str, str] = {}
        self.samples: dict[str, int] = {}
        self.updates: dict[str, np.ndarray] = {}
        self.lock = threading.Condition()
        self.history: list[dict] = []

    def app(self) -> FastAPI:
        api = FastAPI(title="CogniSecure FL Coordinator")

        @api.post("/register")
        def register(r: Register):
            with self.lock:
                self.keys[r.node_id] = r.public_key
                self.samples[r.node_id] = r.n_samples
                self.lock.notify_all()
            return {"registered": r.node_id, "expected": self.expected}

        @api.get("/keys")
        def keys():
            with self.lock:
                if len(self.keys) < self.expected:
                    raise HTTPException(425, "waiting for all participants to register")
                return {"round": self.round, "keys": self.keys, "total_samples": sum(self.samples.values())}

        @api.get("/global")
        def global_weights():
            return {"round": self.round, "weights": _b64(flat(self.model).numpy()), "done": self.round >= self.rounds}

        @api.post("/update")
        def update(u: Update):
            if u.round != self.round:
                raise HTTPException(409, f"stale round {u.round}, server at {self.round}")
            with self.lock:
                self.updates[u.node_id] = _unb64(u.masked_update)
                if len(self.updates) >= self.expected:
                    self._aggregate()
                    self.lock.notify_all()
            return {"accepted": u.node_id, "round": self.round}

        @api.get("/status")
        def status():
            return {"round": self.round, "rounds": self.rounds, "registered": len(self.keys),
                    "updates_this_round": len(self.updates), "history": self.history}

        return api

    def _aggregate(self):
        import torch
        ids = list(self.updates)
        weights = [self.samples[i] for i in ids]
        # each masked update is pre-weighted by the client, so masks cancel in a plain sum
        agg = aggregate_masked([self.updates[i] for i in ids])
        t = torch.from_numpy(agg.astype(np.float32))
        norm = t.norm().item()
        if self.clip and norm > self.clip:
            t = t * (self.clip / norm)
        if self.dp_sigma:
            t = t + torch.randn_like(t) * self.dp_sigma * (self.clip or 1.0) / max(1, len(ids))
        load_flat(self.model, flat(self.model) + t)
        self.round += 1
        self.updates.clear()
        self.history.append({"round": self.round, "participants": ids, "agg_norm": round(norm, 3)})


def serve(server: FLServer, host="0.0.0.0", port=8443, tls: bool = True):
    kw = {}
    if tls and os.path.exists("artifacts/fl_certs/server.crt"):
        kw = dict(ssl_certfile="artifacts/fl_certs/server.crt", ssl_keyfile="artifacts/fl_certs/server.key",
                  ssl_ca_certs="artifacts/fl_certs/ca.crt", ssl_cert_reqs=2)  # CERT_REQUIRED -> mutual TLS
    uvicorn.run(server.app(), host=host, port=port, **kw)
