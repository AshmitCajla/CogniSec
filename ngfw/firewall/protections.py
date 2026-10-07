"""Deterministic protection engine — the firewall's reliable fast path.

The AI ensemble is powerful but probabilistic: its verdicts depend on model confidence and can,
in principle, be evaded by an attacker who shapes individual flow features. A *proper* firewall
also needs a deterministic layer that stops well-known attacks on behaviour alone — counts and
rates over time — regardless of what the model thinks and without any way to perturb a single
flow past it.

This engine runs **before** the AI engine. Each detector keeps a short sliding window of
per-source activity and trips on a threshold:

* ``PORTSCAN``   — one source probing many distinct ports/hosts with tiny, no-data flows
* ``SYN_FLOOD``  — many half-open (SYN, no server response) connections from one source
* ``CONN_FLOOD`` — a flat flood of connections from one source (volumetric DoS)
* ``UDP_FLOOD``  — a flood of UDP flows from one source
* ``BRUTEFORCE`` — repeated connections from one source to an authentication port

It holds only per-source counters (partition-by-source keeps a source on one worker, so the
in-memory state stays correct when the AI tier scales out), the source table is LRU-bounded so
a spoofed-source flood can't exhaust memory, and every threshold is configurable for tuning and
testing. Tripping returns a :class:`Verdict`; the pipeline turns it into an enforced rule.
"""
from __future__ import annotations

import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field


# Labels reuse ngfw.data.schema.ATTACK_CLASSES so dashboards/metrics stay consistent.
@dataclass(frozen=True)
class Verdict:
    action: str          # BLOCK | RATE_LIMIT | ISOLATE | MONITOR
    label: str           # PORTSCAN | DDOS | DOS | BRUTEFORCE
    reason: str          # human-readable, goes into the rule + audit trail
    ttl_seconds: int
    detector: str        # which rule tripped (for metrics/forensics)


@dataclass
class ProtectionConfig:
    enabled: bool = True
    window_s: float = 10.0                 # sliding window for scan/flood detectors
    # port scan: distinct ports (vertical) or distinct hosts (horizontal) from tiny no-data flows
    scan_distinct_ports: int = 15
    scan_distinct_hosts: int = 15
    scan_probe_max_pkts: int = 4           # a flow this small with no payload looks like a probe
    scan_probe_max_bytes: float = 600.0
    # volumetric floods
    syn_flood_count: int = 100             # half-open connections in window
    conn_flood_count: int = 150            # total connections in window
    udp_flood_count: int = 200             # udp flows in window
    # credential brute force
    brute_force_count: int = 12
    brute_force_window_s: float = 30.0
    auth_ports: frozenset = field(default_factory=lambda: frozenset(
        {21, 22, 23, 25, 110, 143, 389, 445, 636, 1433, 3306, 3389, 5432, 5900, 6379}))
    # enforcement
    block_ttl_s: int = 1800
    rate_limit_ttl_s: int = 600
    # robustness: cap tracked sources so a spoofed-source flood cannot exhaust memory
    max_sources: int = 50000

    @classmethod
    def from_env(cls, env: dict | None = None) -> "ProtectionConfig":
        import os
        e = env if env is not None else os.environ
        c = cls(enabled=e.get("NGFW_PROTECTIONS", "1") != "0")
        for name in ("scan_distinct_ports", "scan_distinct_hosts", "syn_flood_count",
                     "conn_flood_count", "udp_flood_count", "brute_force_count"):
            v = e.get(f"NGFW_PROT_{name.upper()}")
            if v is not None:
                try:
                    setattr(c, name, int(v))
                except ValueError:
                    pass
        return c


@dataclass
class _SrcState:
    # (ts, dst, port, proto, probe_like, half_open, is_udp)
    window: deque = field(default_factory=deque)
    auth: deque = field(default_factory=deque)   # (ts, port) hits on authentication ports


def _num(feats, key, default=0.0) -> float:
    try:
        v = feats.get(key, default)
        return float(v) if v is not None else float(default)
    except (TypeError, ValueError):
        return float(default)


class ProtectionEngine:
    """Deterministic, stateful, per-source attack detection. Pure Python, no model, no I/O."""

    def __init__(self, config: ProtectionConfig | None = None):
        self.cfg = config or ProtectionConfig()
        self._src: "OrderedDict[str, _SrcState]" = OrderedDict()
        self.stats = {"PORTSCAN": 0, "SYN_FLOOD": 0, "CONN_FLOOD": 0, "UDP_FLOOD": 0, "BRUTEFORCE": 0}

    # -- state ---------------------------------------------------------------------------
    def _state(self, src: str) -> _SrcState:
        st = self._src.get(src)
        if st is None:
            if len(self._src) >= self.cfg.max_sources:
                self._src.popitem(last=False)     # LRU evict — bounded memory
            st = _SrcState()
            self._src[src] = st
        else:
            self._src.move_to_end(src)
        return st

    @staticmethod
    def _prune(dq: deque, cutoff: float, idx: int = 0) -> None:
        while dq and dq[0][idx] < cutoff:
            dq.popleft()

    # -- main entry ----------------------------------------------------------------------
    def check(self, src: str, dst: str, port: int, feats, ts: float | None = None) -> Verdict | None:
        """Record one flow and return the most severe deterministic verdict it triggers, if any."""
        if not self.cfg.enabled:
            return None
        ts = time.time() if ts is None else float(ts)
        cfg = self.cfg
        proto_udp = _num(feats, "proto_udp") > 0 and _num(feats, "proto_tcp") <= 0
        pkts = _num(feats, "fwd_pkts") + _num(feats, "bwd_pkts")
        bytes_ = _num(feats, "fwd_bytes") + _num(feats, "bwd_bytes")
        probe_like = (not proto_udp) and pkts <= cfg.scan_probe_max_pkts and bytes_ <= cfg.scan_probe_max_bytes
        half_open = (_num(feats, "syn_cnt") >= 1 and _num(feats, "ack_cnt") == 0
                     and _num(feats, "bwd_pkts") == 0)

        st = self._state(src)
        st.window.append((ts, dst, int(port), "udp" if proto_udp else "tcp", probe_like, half_open, proto_udp))
        self._prune(st.window, ts - cfg.window_s)
        if int(port) in cfg.auth_ports and not proto_udp:
            st.auth.append((ts, int(port)))
            self._prune(st.auth, ts - cfg.brute_force_window_s)

        # aggregate the window once
        probe_ports, probe_hosts = set(), set()
        conns = half_opens = udp_count = 0
        for (_t, d, p, _pr, probe, ho, udp) in st.window:
            conns += 1
            if udp:
                udp_count += 1
            if probe:
                probe_ports.add(p)
                probe_hosts.add(d)
            if ho:
                half_opens += 1

        # evaluate detectors, most-severe (longest-lasting block) first
        if len(probe_ports) >= cfg.scan_distinct_ports or len(probe_hosts) >= cfg.scan_distinct_hosts:
            self.stats["PORTSCAN"] += 1
            return Verdict("BLOCK", "PORTSCAN",
                           f"port scan: {len(probe_ports)} ports / {len(probe_hosts)} hosts in {cfg.window_s:.0f}s",
                           cfg.block_ttl_s, "portscan")
        if half_opens >= cfg.syn_flood_count:
            self.stats["SYN_FLOOD"] += 1
            return Verdict("BLOCK", "DDOS", f"SYN flood: {half_opens} half-open conns in {cfg.window_s:.0f}s",
                           cfg.block_ttl_s, "syn_flood")
        auth_hits = len(st.auth)
        if auth_hits >= cfg.brute_force_count:
            self.stats["BRUTEFORCE"] += 1
            return Verdict("BLOCK", "BRUTEFORCE",
                           f"brute force: {auth_hits} auth-port attempts in {cfg.brute_force_window_s:.0f}s",
                           cfg.block_ttl_s, "brute_force")
        if conns >= cfg.conn_flood_count:
            self.stats["CONN_FLOOD"] += 1
            return Verdict("RATE_LIMIT", "DOS", f"connection flood: {conns} conns in {cfg.window_s:.0f}s",
                           cfg.rate_limit_ttl_s, "conn_flood")
        if udp_count >= cfg.udp_flood_count:
            self.stats["UDP_FLOOD"] += 1
            return Verdict("RATE_LIMIT", "DDOS", f"UDP flood: {udp_count} udp flows in {cfg.window_s:.0f}s",
                           cfg.rate_limit_ttl_s, "udp_flood")
        return None

    def housekeeping(self, now: float | None = None) -> int:
        """Drop sources whose windows have fully aged out. Returns number pruned."""
        now = time.time() if now is None else now
        cutoff = now - max(self.cfg.window_s, self.cfg.brute_force_window_s)
        dead = [s for s, st in self._src.items()
                if (not st.window or st.window[-1][0] < cutoff) and (not st.auth or st.auth[-1][0] < cutoff)]
        for s in dead:
            del self._src[s]
        return len(dead)

    @property
    def tracked_sources(self) -> int:
        return len(self._src)
