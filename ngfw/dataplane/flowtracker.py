"""Streaming flow aggregation for the inline data plane.

The batch path (``ngfw.capture.pcap_flows``) reads a finished pcap file. The inline path sees
one packet at a time and must decide *now*, so this tracker accumulates per-5-tuple state
incrementally: it tells the caller when a packet starts a new flow (the moment to run the
deterministic protection check) and emits a flow's aggregated features when the flow closes
(FIN/RST) or goes idle (for optional ML scoring).

Pure Python, no OS dependencies — unit-tested by feeding it :class:`Packet` events.
"""
from __future__ import annotations

import math
from collections import Counter, OrderedDict
from dataclasses import dataclass, field

from ..data.schema import SEQ_LEN


LATE_PACKET_S = 60.0
MAX_PACKETS = 10_000      # a longer flow is scored in segments


@dataclass
class Packet:
    ts: float
    src: str
    dst: str
    sport: int
    dport: int
    proto: str           # "tcp" | "udp"
    length: int          # IP packet length, as in training (no link-layer header)
    syn: bool = False
    ack: bool = False
    rst: bool = False
    fin: bool = False
    psh: bool = False
    window: int = 0      # TCP receive window


@dataclass
class _Flow:
    src: str
    dst: str
    dport: int
    proto: str
    first: float
    last: float
    win: int = 0
    sizes: list = field(default_factory=list)   # signed by direction (+fwd, -bwd)
    gaps: list = field(default_factory=list)     # inter-arrival ms
    flags: Counter = field(default_factory=Counter)
    fins: int = 0
    known: bool = True      # False if we cannot tell which side started the connection


class FlowTracker:
    def __init__(self, idle_timeout_s: float = 120.0, max_flows: int = 200_000):
        self.idle_timeout_s = idle_timeout_s
        self.max_flows = max_flows
        self._flows: "OrderedDict[tuple, _Flow]" = OrderedDict()
        self._closed: "OrderedDict[tuple, float]" = OrderedDict()   # recently finished, by 5-tuple

    def _close(self, key: tuple, f: _Flow) -> dict | None:
        del self._flows[key]
        self._closed[key] = f.last
        if len(self._closed) > 50_000:
            self._closed.popitem(last=False)
        return self._features(f) if f.known else None

    def _late(self, p: Packet, key: tuple, rkey: tuple) -> bool:
        """A last ACK or retransmission after a connection closed. It is not a new connection."""
        if p.proto != "tcp" or (p.syn and not p.ack):
            return False
        return any(p.ts - self._closed.get(k, -1e18) < LATE_PACKET_S for k in (key, rkey))

    def observe(self, p: Packet) -> tuple[bool, dict | None]:
        """Record a packet. Returns (is_new_flow, completed_flow_features_or_None)."""
        key = (p.src, p.dst, p.sport, p.dport, p.proto)
        rkey = (p.dst, p.src, p.dport, p.sport, p.proto)
        is_new = False
        if rkey in self._flows:
            f, direction = self._flows[rkey], -1
            self._flows.move_to_end(rkey)
            active_key = rkey
        else:
            f = self._flows.get(key)
            if f is None and self._late(p, key, rkey):
                return False, None
            if f is None:
                if len(self._flows) >= self.max_flows:
                    self._flows.popitem(last=False)        # bound memory
                if p.proto == "tcp" and p.syn and p.ack:
                    # A SYN-ACK is a server's reply: we missed the client's SYN. Recording the
                    # server as the source could get the victim blocked instead of the attacker.
                    f = _Flow(p.dst, p.src, p.sport, p.proto, p.ts, p.ts)
                    self._flows[rkey] = f
                    key, direction = rkey, -1
                else:
                    f = _Flow(p.src, p.dst, p.dport, p.proto, p.ts, p.ts,
                              win=p.window if p.proto == "tcp" else 0)
                    self._flows[key] = f
                    direction = 1
                    # With no SYN we joined partway through. Only a packet towards a well-known
                    # port clearly comes from the client. Guessing wrong would blame the server.
                    f.known = p.proto != "tcp" or p.syn or (p.dport < 1024 <= p.sport)
                is_new = direction == 1 and f.known     # only a client's packet is an attempt
            else:
                self._flows.move_to_end(key)
                direction = 1
            active_key = key

        gap = (p.ts - f.last) * 1000 if f.sizes else 0.0
        f.last = p.ts
        f.sizes.append(p.length * direction)
        f.gaps.append(gap)
        if p.proto == "tcp":
            for name, on in (("syn", p.syn), ("ack", p.ack), ("rst", p.rst), ("fin", p.fin), ("psh", p.psh)):
                if on:
                    f.flags[name] += 1
            if p.fin:
                f.fins += 1

        completed = None
        if len(f.sizes) >= MAX_PACKETS:         # one long flow must not use unlimited memory
            completed = self._features(f) if f.known else None
            del self._flows[active_key]     # still open: later packets continue in a new segment
        elif p.proto == "tcp" and (p.rst or f.fins >= 2):
            completed = self._close(active_key, f)
        return is_new, completed

    def prune_idle(self, now: float) -> list[dict]:
        """Emit features for flows idle past the timeout, and drop them. Call periodically."""
        out, dead = [], []
        for k, f in self._flows.items():
            if now - f.last >= self.idle_timeout_s:
                dead.append((k, f))
        for k, f in dead:
            done = self._close(k, f)
            if done is not None:
                out.append(done)
        for k in [k for k, t in self._closed.items() if now - t >= LATE_PACKET_S]:
            del self._closed[k]
        return out

    @property
    def active(self) -> int:
        return len(self._flows)

    @staticmethod
    def _features(f: _Flow) -> dict:
        """Aggregate a flow into the CogniSecure feature schema (header/behaviour only)."""
        import numpy as np
        sizes = np.array([abs(s) for s in f.sizes], float)
        dirs = np.array([1 if s > 0 else -1 for s in f.sizes])
        iats = np.array(f.gaps, float)
        fwd = dirs > 0
        dur = max((f.last - f.first) * 1000, 0.1)
        ia = iats[1:] if len(iats) > 1 else np.array([0.0])
        feat = {
            "duration_ms": dur, "fwd_pkts": int(fwd.sum()), "bwd_pkts": int((~fwd).sum()),
            "fwd_bytes": float(sizes[fwd].sum()), "bwd_bytes": float(sizes[~fwd].sum()),
            "pkt_len_mean": float(sizes.mean()) if len(sizes) else 0.0,
            "pkt_len_std": float(sizes.std()) if len(sizes) else 0.0,
            "pkt_len_max": float(sizes.max()) if len(sizes) else 0.0,
            "pkt_len_min": float(sizes.min()) if len(sizes) else 0.0,
            "iat_mean_ms": float(ia.mean()), "iat_std_ms": float(ia.std()),
            "iat_max_ms": float(ia.max()), "iat_min_ms": float(ia.min()),
            "bytes_per_s": float(sizes.sum() / (dur / 1000)), "pkts_per_s": float(len(sizes) / (dur / 1000)),
            "syn_cnt": f.flags["syn"], "ack_cnt": f.flags["ack"], "rst_cnt": f.flags["rst"],
            "fin_cnt": f.flags["fin"], "psh_cnt": f.flags["psh"],
            "down_up_ratio": float(sizes[~fwd].sum() / (sizes[fwd].sum() + 1)), "init_win_fwd": f.win,
            "dst_port_wellknown": float(f.dport < 1024), "dst_port_norm": f.dport / 65535,
            "proto_tcp": float(f.proto == "tcp"), "proto_udp": float(f.proto == "udp"),
        }
        return {"src_ip": f.src, "dst_ip": f.dst, "dst_port": int(f.dport), "ts": f.first, "features": feat,
                "packet_sizes": [float(s) for s in f.sizes[:SEQ_LEN]],
                "packet_iats_ms": [max(0.0, float(g)) for g in f.gaps[:SEQ_LEN]]}
