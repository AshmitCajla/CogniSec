"""Host inventory + admin allowlist — the "connected PCs" view of a real firewall.

A production firewall lets an admin see every host behind/through it and act on each one. This
module provides that:

* **Inventory** — every IP the firewall has seen, with segment, first/last seen, flow and byte
  counts, the worst threat score and attack labels observed, and the last action taken. Kept
  in-process per node (like the other dashboard aggregates), bounded by LRU eviction.
* **Allowlist (trust)** — IPs an admin has marked *safe*. Trusted sources are never blocked, not
  even by the deterministic protection layer. Stored in the shared ``StateStore`` so the decision
  is authoritative across every worker/gateway and survives a restart.

Blocking a host ("harmful") is just a persistent firewall rule via the existing Enforcer, so this
module stays focused on inventory + trust; the :class:`~ngfw.firewall.pipeline.NGFW` wires the two
together (``trust_host`` / ``block_host`` / ``forget_host`` / ``host_inventory``).
"""
from __future__ import annotations

import threading
import time

NS_TRUST = "hosts_trust"


class HostRegistry:
    def __init__(self, store=None, max_hosts: int = 50000, trust_cache_ttl: float = 1.0):
        self.store = store
        self.max_hosts = max_hosts
        self._hosts: dict[str, dict] = {}
        self._trusted_local: set[str] = set()       # used when there is no shared store
        self._trusted_cache: set[str] = set()
        self._trust_meta: dict[str, dict] = {}
        self._cache_at = 0.0
        self._cache_ttl = trust_cache_ttl
        self.lock = threading.Lock()

    # ----------------------------------------------------------------- trust (allowlist)
    def refresh_trusted(self) -> set[str]:
        """Return the current trusted set, refreshing from the shared store at most once/sec."""
        if self.store is None:
            return self._trusted_local
        now = time.time()
        if now - self._cache_at >= self._cache_ttl:
            recs = self.store.hvals(NS_TRUST)
            self._trusted_cache = {r["ip"] for r in recs}
            self._trust_meta = {r["ip"]: r for r in recs}
            self._cache_at = now
        return self._trusted_cache

    def is_trusted(self, ip: str) -> bool:
        return ip in self.refresh_trusted()

    def trust(self, ip: str, by: str = "admin") -> dict:
        rec = {"ip": ip, "trusted": True, "by": by, "ts": time.time()}
        if self.store is not None:
            self.store.hset(NS_TRUST, ip, rec, ttl=None)   # persistent, shared
            self._cache_at = 0.0                            # force refresh
        else:
            self._trusted_local.add(ip)
            self._trust_meta[ip] = rec
        return rec

    def untrust(self, ip: str) -> bool:
        if self.store is not None:
            ok = self.store.hdel(NS_TRUST, ip)
            self._cache_at = 0.0
            return ok
        self._trust_meta.pop(ip, None)
        if ip in self._trusted_local:
            self._trusted_local.discard(ip)
            return True
        return False

    # ----------------------------------------------------------------- inventory
    def observe_event(self, ev: dict) -> None:
        """Record both endpoints of a flow event into the inventory."""
        ts = float(ev.get("ts", time.time()))
        src, dst = ev.get("src_ip"), ev.get("dst_ip")
        threat = float(ev.get("threat_score", 0.0) or 0.0)
        label = ev.get("label", "BENIGN")
        action = ev.get("action", "ALLOW")
        nbytes = float(ev.get("bytes", 0.0) or 0.0)
        with self.lock:
            if src:
                self._touch(src, ev.get("src_segment", "?"), ts, nbytes, threat, label, action,
                            direction="out")
            if dst and dst != src:
                # the destination is a party to the flow; attribute presence/volume, not the verdict
                self._touch(dst, ev.get("dst_segment", "?"), ts, nbytes, 0.0, "BENIGN", "ALLOW",
                            direction="in")
            if len(self._hosts) > self.max_hosts:
                self._evict()

    def _touch(self, ip, segment, ts, nbytes, threat, label, action, direction) -> None:
        h = self._hosts.get(ip)
        if h is None:
            h = self._hosts[ip] = {"ip": ip, "segment": segment, "first_seen": ts, "last_seen": ts,
                                   "flows": 0, "inbound": 0, "outbound": 0, "bytes": 0.0,
                                   "max_threat": 0.0, "worst_label": "BENIGN", "last_action": action,
                                   "last_label": label, "attack_types": set()}
        if segment and segment != "?":
            h["segment"] = segment
        h["last_seen"] = max(h["last_seen"], ts)
        h["first_seen"] = min(h["first_seen"], ts)
        h["flows"] += 1
        h["inbound" if direction == "in" else "outbound"] += 1
        h["bytes"] += nbytes
        h["last_action"], h["last_label"] = action, label
        if threat > h["max_threat"]:
            h["max_threat"] = threat
        if label not in ("BENIGN", "RULE_MATCH", "UNINSPECTED", "ANOMALY", None):
            h["attack_types"].add(label)
            h["worst_label"] = label
        elif label == "ANOMALY" and h["worst_label"] == "BENIGN":
            h["worst_label"] = "ANOMALY"

    def _evict(self) -> None:
        # drop the least-recently-seen 10% to stay bounded under a churn/spoof flood
        victims = sorted(self._hosts, key=lambda k: self._hosts[k]["last_seen"])[: self.max_hosts // 10]
        for k in victims:
            del self._hosts[k]

    def forget(self, ip: str) -> bool:
        with self.lock:
            return self._hosts.pop(ip, None) is not None

    def get(self, ip: str) -> dict | None:
        with self.lock:
            h = self._hosts.get(ip)
            return self._public(h) if h else None

    def records(self) -> list[dict]:
        with self.lock:
            return [self._public(h) for h in self._hosts.values()]

    def _public(self, h: dict) -> dict:
        d = dict(h)
        d["attack_types"] = sorted(h["attack_types"])
        d["max_threat"] = round(h["max_threat"], 4)
        d["bytes"] = round(h["bytes"], 1)
        return d

    def count(self) -> int:
        return len(self._hosts)
