"""Tamper-evident audit trail (hash-chained JSON lines).

Every firewall decision is written with its model rationale (XAI factors, per-model votes,
RL Q-values, Zero Trust reasons, playbook steps). Each record stores the SHA-256 of the
previous record, so deleting or editing any line breaks the chain - ``verify()`` detects it.
This supports forensic review and ISO/IEC 27001 A.8.15 (logging) evidence.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, path: str):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.lock = threading.Lock()
        self.prev = GENESIS
        self.count = 0
        if os.path.exists(path):
            with open(path) as f:
                for line in f:
                    if line.strip():
                        self.prev = json.loads(line)["hash"]
                        self.count += 1

    def append(self, record: dict) -> str:
        with self.lock:
            body = json.dumps(record, sort_keys=True, default=str)
            h = hashlib.sha256((self.prev + body).encode()).hexdigest()
            with open(self.path, "a") as f:
                f.write(json.dumps({"prev": self.prev, "hash": h, "record": record}, default=str) + "\n")
            self.prev = h
            self.count += 1
            return h

    def find(self, key: str, value: str) -> dict | None:
        if not os.path.exists(self.path):
            return None
        with open(self.path) as f:
            for line in f:
                rec = json.loads(line)
                if str(rec["record"].get(key)) == value:
                    return rec
        return None

    @staticmethod
    def verify(path: str) -> dict:
        prev, n = GENESIS, 0
        with open(path) as f:
            for i, line in enumerate(f, 1):
                rec = json.loads(line)
                body = json.dumps(rec["record"], sort_keys=True, default=str)
                if rec["prev"] != prev or hashlib.sha256((prev + body).encode()).hexdigest() != rec["hash"]:
                    return {"valid": False, "broken_at_line": i, "records_checked": n}
                prev, n = rec["hash"], n + 1
        return {"valid": True, "records_checked": n, "head": prev}
