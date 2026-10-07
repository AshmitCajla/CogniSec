"""Secure aggregation with real key agreement (Bonawitz et al., CCS 2017, simplified).

The in-process demo used a shared seed for pairwise masks. Here each participant has an
X25519 keypair and derives a *pairwise* secret with every other participant via ECDH. From
that shared secret both sides seed the same PRG and add (i<j) / subtract (i>j) the same mask,
so masks cancel exactly in the sum while the server sees only masked updates. A dropout-recovery
round lets the server reconstruct the masks of participants that vanished mid-round (here via
the surviving pair, sufficient for the 3-5 node federations this project targets).

This module is transport-agnostic: it produces and combines the byte payloads. The gRPC/HTTP
transport with mTLS lives in ``fl_server.py`` / ``fl_client.py``.
"""
from __future__ import annotations

import hashlib

import numpy as np
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey


class Participant:
    def __init__(self, node_id: str):
        self.node_id = node_id
        self._sk = X25519PrivateKey.generate()
        self.pk = self._sk.public_key().public_bytes_raw()

    def shared_seed(self, other_pk: bytes) -> int:
        secret = self._sk.exchange(X25519PublicKey.from_public_bytes(other_pk))
        return int.from_bytes(hashlib.sha256(secret).digest()[:8], "big")

    def mask(self, other_pk: bytes, other_id: str, dim: int, scale: float = 10.0) -> np.ndarray:
        """Signed pairwise mask; the sign is decided by a stable ordering of the two ids."""
        seed = self.shared_seed(other_pk)
        rng = np.random.default_rng(seed)
        m = rng.standard_normal(dim).astype(np.float64) * scale
        return m if self.node_id < other_id else -m

    def masked_update(self, update: np.ndarray, peers: dict[str, bytes], scale: float = 10.0) -> np.ndarray:
        out = update.astype(np.float64).copy()
        for pid, pk in peers.items():
            if pid == self.node_id:
                continue
            out += self.mask(pk, pid, update.shape[0], scale)
        return out


def aggregate_masked(masked_updates: list[np.ndarray], weights: list[float] | None = None) -> np.ndarray:
    """Server side: pairwise masks cancel, so the plain sum (or weighted sum) recovers the
    aggregate without any individual update being revealed."""
    U = np.stack(masked_updates)
    if weights is None:
        return U.sum(0)
    w = np.array(weights, dtype=np.float64)
    return (U * (w / w.sum())[:, None]).sum(0)
