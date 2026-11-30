"""The live feature contract: every input of the flow model, computed one way everywhere.

Training (from PCAP files), live capture, inline mode and the API all call
:class:`FeatureBuilder`. Each feature is computed from flow records that our own sensors produce.

**Left out on purpose**, because they identify a tool, a lab or a host and not behaviour:
addresses, ports, TCP window, and any size that includes IP or TCP headers. A scanner's SYN is
smaller than an operating system's, so header sizes would teach the model to recognise nmap.

One flow is often not enough: a single refused connection looks the same in a scan and in a typing
mistake. So each flow also carries what its source did in the previous 60 seconds (``ctx_*``),
using only flows that were reported before it.
"""
from __future__ import annotations

import math
from collections import Counter, OrderedDict, deque

from ..firewall.protections import FAILED, OUTCOMES

VERSION = "flow-v2.0"
WINDOW_S = 60.0
MAX_SOURCES = 50_000
MAX_HISTORY = 2_000

# name -> where it comes from. The order is the model's input order.
PROVENANCE: "OrderedDict[str, str]" = OrderedDict([
    ("duration_ms", "last packet time - first packet time"),
    ("fwd_pkts", "packets from the client"),
    ("bwd_pkts", "packets from the server"),
    ("fwd_data_bytes", "TCP/UDP payload bytes from the client"),
    ("bwd_data_bytes", "TCP/UDP payload bytes from the server"),
    ("fwd_data_per_pkt", "fwd_data_bytes / fwd_pkts"),
    ("bwd_data_per_pkt", "bwd_data_bytes / bwd_pkts"),
    ("data_per_s", "all payload bytes / duration (at least 1 ms)"),
    ("pkts_per_s", "all packets / duration (at least 1 ms)"),
    ("iat_mean_ms", "mean gap between packets, both directions"),
    ("iat_std_ms", "standard deviation of the gaps"),
    ("iat_max_ms", "longest gap"),
    ("rst_cnt", "packets with RST"),
    ("fin_cnt", "packets with FIN"),
    ("psh_ratio", "packets with PSH / all packets"),
    ("proto_udp", "1 for UDP, 0 for TCP"),
    *((f"outcome_{o}", f"1 if the flow ended as {o}") for o in OUTCOMES),
    ("dns_name_len", "length of the first DNS name asked for, or 0"),
    ("dns_name_entropy", "Shannon entropy of that name's characters, or 0"),
    ("ctx_flows_10s", "this source's earlier flows in the last 10 s"),
    ("ctx_flows_60s", "this source's earlier flows in the last 60 s"),
    ("ctx_hosts_60s", "distinct servers in those 60 s"),
    ("ctx_ports_60s", "distinct server ports in those 60 s (a count, not which ports)"),
    ("ctx_failed_ratio", "share of those flows that failed"),
    ("ctx_same_target", "those flows to this flow's server and port"),
    ("ctx_same_target_data", "mean payload bytes of the flows to the same target"),
    ("ctx_dns_names", "distinct DNS names asked for in those 60 s"),
])
FEATURES = list(PROVENANCE)
# Raw flow fields that build() reads. The API must pass every one of them through.
INPUTS = frozenset({"duration_ms", "fwd_pkts", "bwd_pkts", "fwd_data_bytes", "bwd_data_bytes", "fwd_bytes", "bwd_bytes",
                    "iat_mean_ms", "iat_std_ms", "iat_max_ms", "rst_cnt", "fin_cnt", "psh_cnt", "proto_tcp", "proto_udp"})
LOG_FEATURES = {f for f in FEATURES if f not in {"psh_ratio", "proto_udp", "ctx_failed_ratio", "dns_name_entropy"}
                and not f.startswith("outcome_")}


def _n(d, key: str, default: float = 0.0) -> float:
    try:
        v = float(d.get(key, default))
    except (TypeError, ValueError):
        return default
    return v if math.isfinite(v) else default


def _entropy(s: str) -> float:
    return -sum(n / len(s) * math.log2(n / len(s)) for n in Counter(s).values()) if s else 0.0


def estimate_outcome(f) -> str:
    """For collectors that do not report an outcome. Our own sensors always do."""
    bwd = _n(f, "bwd_pkts")
    if _n(f, "proto_udp") > 0 and _n(f, "proto_tcp") <= 0:
        return "answered" if bwd else "one_way"
    if not bwd:
        return "unanswered"
    if _n(f, "rst_cnt") and _n(f, "fwd_pkts") + bwd <= 3:
        return "refused"
    return "established"


class FeatureBuilder:
    """Adds context to flows, in the order in which they are reported. One per process."""

    def __init__(self, window_s: float = WINDOW_S, max_sources: int = MAX_SOURCES):
        self.window_s, self.max_sources = window_s, max_sources
        # source -> deque of (end, dst, port, failed, data, dns name)
        self._src: "OrderedDict[str, deque]" = OrderedDict()

    def build(self, src: str, dst: str, port: int, ts: float, features: dict, outcome: str | None = None,
              dns_query: str | None = None, remember: bool = True) -> list[float]:
        """The model's input for one flow. It then becomes context for later flows."""
        f = features
        fwd, bwd = _n(f, "fwd_pkts"), _n(f, "bwd_pkts")
        dur = max(0.0, _n(f, "duration_ms"))
        outcome = outcome if outcome in OUTCOMES else estimate_outcome(f)
        if "fwd_data_bytes" in f or "bwd_data_bytes" in f:
            fd, bd = _n(f, "fwd_data_bytes"), _n(f, "bwd_data_bytes")
        else:       # other collectors usually count whole packets: take off the smallest headers
            h = 28 if _n(f, "proto_udp") > 0 else 40
            fd, bd = max(0.0, _n(f, "fwd_bytes") - h * fwd), max(0.0, _n(f, "bwd_bytes") - h * bwd)
        pkts, data, secs = max(1.0, fwd + bwd), fd + bd, max(dur, 1.0) / 1000
        end = float(ts) + dur / 1000

        past = self._src.get(src)
        if past is None:
            past = deque(maxlen=MAX_HISTORY)
            if remember:
                if len(self._src) >= self.max_sources:
                    self._src.popitem(last=False)
                self._src[src] = past
        else:
            self._src.move_to_end(src)
        # Flows are reported when they end or time out, so they can be slightly out of order.
        while past and past[0][0] < end - 4 * self.window_s:
            past.popleft()
        recent = [p for p in past if end - self.window_s <= p[0] <= end + self.window_s]
        same = [p[4] for p in recent if p[1] == dst and p[2] == port]
        name = (dns_query or "")[:255] if port == 53 else ""
        row = {
            "duration_ms": dur, "fwd_pkts": fwd, "bwd_pkts": bwd, "fwd_data_bytes": fd, "bwd_data_bytes": bd,
            "fwd_data_per_pkt": fd / max(1.0, fwd), "bwd_data_per_pkt": bd / max(1.0, bwd),
            "data_per_s": data / secs, "pkts_per_s": (fwd + bwd) / secs,
            "iat_mean_ms": _n(f, "iat_mean_ms"), "iat_std_ms": _n(f, "iat_std_ms"), "iat_max_ms": _n(f, "iat_max_ms"),
            "rst_cnt": _n(f, "rst_cnt"), "fin_cnt": _n(f, "fin_cnt"), "psh_ratio": _n(f, "psh_cnt") / pkts,
            "proto_udp": float(_n(f, "proto_udp") > 0),
            "dns_name_len": float(len(name)), "dns_name_entropy": _entropy(name.lower()),
            "ctx_flows_10s": float(sum(1 for p in recent if p[0] >= end - 10)), "ctx_flows_60s": float(len(recent)),
            "ctx_hosts_60s": float(len({p[1] for p in recent})), "ctx_ports_60s": float(len({p[2] for p in recent})),
            "ctx_failed_ratio": sum(p[3] for p in recent) / len(recent) if recent else 0.0,
            "ctx_same_target": float(len(same)), "ctx_same_target_data": sum(same) / len(same) if same else 0.0,
            "ctx_dns_names": float(len({p[5] for p in recent if p[5]})),
            **{f"outcome_{o}": float(o == outcome) for o in OUTCOMES},
        }
        if remember:
            past.append((end, dst, port, outcome in FAILED, data, name))
        return [row[k] for k in FEATURES]


def transform(X):
    """Compress heavy-tailed columns. The same for every model, and needs no fitting."""
    import numpy as np
    X = np.nan_to_num(np.asarray(X, dtype=np.float64), nan=0.0, posinf=1e12, neginf=0.0)
    out = X.copy()
    idx = [i for i, f in enumerate(FEATURES) if f in LOG_FEATURES]
    out[:, idx] = np.log1p(np.clip(X[:, idx], 0, 1e12))
    return out.astype(np.float32)
