"""Federated-learning participant. Trains locally, shares only masked model updates over mTLS.

  python -m ngfw.federated.fl_client --node bank --server https://localhost:8443 \
      --data data/... --node-cert artifacts/fl_certs/bank.crt --node-key artifacts/fl_certs/bank.key
"""
from __future__ import annotations

import base64
import copy
import io
import time

import numpy as np
import requests

from ..models.nets import TabularMLP
from .fedavg import flat, load_flat, local_train
from .fedavg import Node as _Node
from .secure_agg import Participant


def _b64(a): buf = io.BytesIO(); np.save(buf, a); return base64.b64encode(buf.getvalue()).decode()
def _unb64(s): return np.load(io.BytesIO(base64.b64decode(s)))


class FLClient:
    def __init__(self, node_id: str, server: str, X: np.ndarray, y: np.ndarray, n_features: int, n_classes: int,
                 cert: tuple[str, str] | None = None, ca: str | None = None, local_epochs: int = 2):
        self.node_id = node_id
        self.server = server.rstrip("/")
        self.X, self.y = X, y
        self.n_features, self.n_classes = n_features, n_classes
        self.local_epochs = local_epochs
        self.part = Participant(node_id)
        self.sess = requests.Session()
        self.sess.trust_env = False  # ignore ambient HTTPS_PROXY / CA bundle; use only the federation CA
        if cert:
            self.sess.cert = cert
        self.sess.verify = ca or False

    def _get(self, path):
        for _ in range(60):
            r = self.sess.get(f"{self.server}{path}")
            if r.status_code == 425:  # waiting for peers
                time.sleep(1); continue
            r.raise_for_status()
            return r.json()
        raise TimeoutError(path)

    def run(self) -> dict:
        self.sess.post(f"{self.server}/register",
                       json={"node_id": self.node_id, "public_key": base64.b64encode(self.part.pk).decode(),
                             "n_samples": int(len(self.y))}).raise_for_status()
        directory = self._get("/keys")
        peers = {nid: base64.b64decode(pk) for nid, pk in directory["keys"].items()}
        total = directory["total_samples"]
        while True:
            g = self._get("/global")
            if g["done"]:
                break
            rnd = g["round"]
            model = TabularMLP(self.n_features, self.n_classes)
            load_flat(model, __import__("torch").from_numpy(_unb64(g["weights"])))
            node = _Node(self.node_id, self.X, self.y)
            delta = local_train(model, node, self.n_classes, epochs=self.local_epochs, seed=rnd).numpy()
            # pre-weight by this node's share of the federation's data, so the server's plain
            # sum of masked updates is exactly the weighted (FedAvg) average
            weighted = delta * (len(self.y) / total)
            masked = self.part.masked_update(weighted, peers)
            r = self.sess.post(f"{self.server}/update",
                               json={"node_id": self.node_id, "round": rnd, "masked_update": _b64(masked)})
            if r.status_code == 409:  # someone else already advanced the round
                continue
            r.raise_for_status()
            # wait for the round to advance
            for _ in range(120):
                if self._get("/status")["round"] > rnd:
                    break
                time.sleep(0.5)
        return {"node": self.node_id, "final_round": g["round"]}
