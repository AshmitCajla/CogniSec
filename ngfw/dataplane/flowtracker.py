"""Streaming flow aggregation for the inline data plane.

The batch path (``ngfw.capture.pcap_flows``) reads a finished pcap file. The inline path sees
one packet at a time and must decide *now*, so this tracker accumulates per-5-tuple state
incrementally. It is the only flow extractor: live capture, inline inspection, PCAP import and
model training all use it, so a feature always means the same thing.

It emits a flow's features when the flow closes (FIN/RST) or goes idle, with how the connection
turned out:

* TCP ``established`` (data was exchanged), ``empty`` (connected, but sent no data), ``refused``,
  ``half_open`` (the client never finished the handshake) or ``unanswered``
* UDP ``answered`` or ``one_way``

With ``signals=True`` it also reports handshakes as they start and finish. A single SYN says
nothing about intent, so callers must judge a source by outcomes, never by first packets.

Pure Python, no OS dependencies — unit-tested by feeding it :class:`Packet` events.
"""
from __future__ import annotations

from collections import Counter, OrderedDict
from dataclasses import dataclass, field

from ..data.schema import SEQ_LEN


LATE_PACKET_S = 60.0
MAX_PACKETS = 10_000      # a longer flow is scored in segments
HANDSHAKE_S = 3.0         # longer than the usual 1 s SYN retry, and than satellite delays
MAX_HANDSHAKES = 100_000
STALLED_S = 10.0
MAX_QUERIES = 256         # distinct DNS names remembered for one flow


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
    payload: int | None = None   # bytes after the TCP/UDP header; estimated from length if unknown
    dns_query: str | None = None

    @property
    def data(self) -> int:
        return self.payload if self.payload is not None else max(0, self.length - 60)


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
    opened: bool = False    # we saw the client's SYN (or the reply to it)
    synack: bool = False
    established: bool = False
    refused: bool = False
    data: list = field(default_factory=lambda: [0, 0])      # payload bytes [client, server]
    dns_query: str | None = None
    queries: dict = field(default_factory=dict)             # every distinct DNS name the client asked: name -> time
    turns: int = 0          # times the client sent data after the server had (requests on a kept-alive connection)
    said: int = 0           # who sent the last data: 1 client, -1 server, 0 nobody yet
    enc: object = None      # tls_meta.EncryptedMeta, only with FlowTracker(encrypted_meta=True)


class FlowTracker:
    def __init__(self, idle_timeout_s: float = 120.0, max_flows: int = 200_000, signals: bool = False,
                 encrypted_meta: bool = False):
        self.encrypted_meta = encrypted_meta   # read TLS/QUIC handshake metadata from payloads given to observe()
        self.signals: list[tuple] | None = [] if signals else None    # (kind, key, ts); key[:2] is src, dst
        self._handshakes: "OrderedDict[tuple, float]" = OrderedDict()
        self.idle_timeout_s = idle_timeout_s
        self.max_flows = max_flows
        self._flows: "OrderedDict[tuple, _Flow]" = OrderedDict()
        self.odd: Counter = Counter()       # odd TCP flags by source, since the last observations()
        # Mid-stream TCP packets (no handshake seen) that got only a reset back, as in an ACK scan, by
        # the sender of the first packet: {source: {(destination, port)}}, since the last observations()
        self.resets: dict = {}
        self._closed: "OrderedDict[tuple, float]" = OrderedDict()   # recently finished, by 5-tuple

    def _signal(self, kind: str, key: tuple, ts: float) -> None:
        """``attempt`` opens a handshake; every other kind finishes it, exactly once."""
        if self.signals is None:
            return
        if kind == "attempt":
            if len(self._handshakes) >= MAX_HANDSHAKES:     # forget the oldest, without blaming anyone
                old, _ = self._handshakes.popitem(last=False)
                self.signals.append(("forgotten", old, ts))
            self._handshakes[key] = ts
        elif self._handshakes.pop(key, None) is None:
            return
        self.signals.append((kind, key, ts))

    def check_handshakes(self, now: float) -> None:
        """Report handshakes that have taken too long. Cheap: the oldest is always first."""
        while self._handshakes:
            key, started = next(iter(self._handshakes.items()))
            if now - started < HANDSHAKE_S:
                return
            f = self._flows.get(key)
            self._signal("half_open" if f is not None and f.synack else "unanswered", key, now)

    def _handshake(self, f: _Flow, key: tuple, p: Packet, direction: int) -> None:
        if direction > 0:
            f.data[0] += p.data
            # Data or an ACK of the SYN-ACK means the handshake finished. Data alone is enough, so
            # a sensor that sees only one direction does not mistake normal use for a scan.
            if not f.established and p.ack and not p.syn and not p.rst and (f.synack or p.data > 0):
                f.established = True
                self._signal("established", key, p.ts)
            elif p.rst and f.synack and not f.established:
                self._signal("half_open", key, p.ts)
        else:
            f.data[1] += p.data
            if p.syn and p.ack:
                f.synack = True
            elif p.rst and not f.synack and not f.established:
                f.refused = True
                self._signal("refused", key, p.ts)

    def _reset_probe(self, f: _Flow) -> None:
        """The first packet we saw of this connection carried no data and no SYN, and the only reply was a
        reset: the receiver had no such connection. An ACK scan looks like this. It is reported against the
        sender of that packet, which is known here, and never used to guess who opened a connection."""
        if f.src in self.resets or len(self.resets) < 10_000:      # bound memory
            seen = self.resets.setdefault(f.src, set())
            if len(seen) < 4096:
                seen.add((f.dst, f.dport))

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

    def observe(self, p: Packet, payload: bytes | None = None) -> tuple[bool, dict | None]:
        """Record a packet. Returns (is_new_flow, completed_flow_features_or_None).

        ``payload`` (the bytes after the TCP/UDP header) is only read with ``encrypted_meta``, and
        only the clear-text TLS/QUIC handshake fields of each flow's first packets are kept.
        """
        if p.proto == "tcp" and (not (p.ack or p.syn or p.rst) or p.syn and (p.fin or p.rst)):
            if p.src in self.odd or len(self.odd) < 10_000:     # bound memory
                self.odd[p.src] += 1
        key = (p.src, p.dst, p.sport, p.dport, p.proto)
        rkey = (p.dst, p.src, p.dport, p.sport, p.proto)
        is_new = False
        f: _Flow | None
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
                    f = _Flow(p.dst, p.src, p.sport, p.proto, p.ts, p.ts, opened=True)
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
                    f.opened = p.proto == "tcp" and p.syn
                    if f.opened:
                        self._signal("attempt", key, p.ts)
                is_new = direction == 1 and f.known     # only a client's packet is an attempt
            else:
                self._flows.move_to_end(key)
                direction = 1
            active_key = key

        gap = (p.ts - f.last) * 1000 if f.sizes else 0.0
        f.last = p.ts
        f.sizes.append(p.length * direction)
        f.gaps.append(gap)
        if p.dns_query and direction > 0:
            if f.dns_query is None:
                f.dns_query = p.dns_query
            if len(f.queries) < MAX_QUERIES:
                f.queries.setdefault(p.dns_query, p.ts)
        if p.data > 0 and p.proto == "tcp":
            if direction > 0 and f.said < 0:
                f.turns += 1
            f.said = direction
        if self.encrypted_meta and payload and (f.enc is None or not f.enc.done):
            from .tls_meta import EncryptedMeta
            f.enc = f.enc or EncryptedMeta()
            f.enc.add(direction, payload, p.ts, p.proto)
        if p.proto == "udp":
            f.data[0 if direction > 0 else 1] += p.data
        if p.proto == "tcp":
            if direction < 0 and p.rst and not f.opened and len(f.sizes) == 2 and f.sizes[0] > 0 \
                    and not f.flags["syn"] and not f.flags["rst"] and sum(f.data) == 0 and not p.data:
                self._reset_probe(f)
            self._handshake(f, active_key, p, direction)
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

    def observations(self, now: float, icmp: Counter, seconds: float, limit: int = 100) -> list[dict]:
        """Things that finished flows cannot show: idle open connections, and ICMP volume.

        A *stalled* connection is open and at least ten seconds old, the server has sent nothing,
        and the client has sent very little. Slowloris looks like this. Keep-alive, SSH and database
        connections do not, because the server has answered.

        *Odd flags* are TCP combinations that no normal system sends, as in FIN, NULL and Xmas scans.
        Those have no SYN, so on their own they look like connections that were already open.

        *Reset probes* are distinct targets (host and port) where a source's first packet, without a
        handshake or data, got only a reset back, as in an ACK scan.
        """
        stalled: Counter = Counter()
        for (src, dst, _, dport, proto), f in self._flows.items():
            if proto == "tcp" and f.known and f.established and now - f.first >= STALLED_S \
                    and f.data[1] == 0 and f.data[0] < 4096:
                stalled[(src, dst, dport)] += 1
        out = [{"kind": "stalled", "src_ip": s, "dst_ip": d, "dst_port": p, "count": n, "seconds": STALLED_S}
               for (s, d, p), n in stalled.most_common(limit) if n >= 10]
        out += [{"kind": "icmp", "src_ip": s, "count": n, "seconds": round(max(seconds, 0.1), 2)}
                for s, n in icmp.most_common(limit) if s and n >= 100]
        out += [{"kind": "odd_flags", "src_ip": s, "count": n, "seconds": round(max(seconds, 0.1), 2)}
                for s, n in self.odd.most_common(limit) if n >= 10]
        resets = sorted(((len(t), s) for s, t in self.resets.items() if len(t) >= 10), reverse=True)[:limit]
        out += [{"kind": "reset_probes", "src_ip": s, "count": n, "seconds": round(max(seconds, 0.1), 2)}
                for n, s in resets]
        self.odd.clear()
        self.resets.clear()
        return out

    @property
    def active(self) -> int:
        return len(self._flows)

    @staticmethod
    def outcome(f: _Flow) -> str:
        replied = any(s < 0 for s in f.sizes)
        if f.proto == "udp":
            return "answered" if replied else "one_way"
        if f.established or not f.opened:       # joined partway through: it was already open
            return "established" if sum(f.data) > 0 or not f.opened else "empty"
        if f.refused:
            return "refused"
        if f.synack:
            return "half_open"
        return "established" if replied and sum(f.data) > 0 else "unanswered"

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
            "fwd_data_bytes": float(f.data[0]), "bwd_data_bytes": float(f.data[1]),
        }
        out = {"src_ip": f.src, "dst_ip": f.dst, "dst_port": int(f.dport), "ts": f.first, "features": feat,
                "outcome": FlowTracker.outcome(f), "dns_query": f.dns_query,
                "dns_queries": [[t, q] for q, t in f.queries.items()] if len(f.queries) > 1 else None,
                "turns": f.turns,
                "packet_sizes": [float(s) for s in f.sizes[:SEQ_LEN]],
                "packet_iats_ms": [max(0.0, float(g)) for g in f.gaps[:SEQ_LEN]]}
        if f.enc is not None and (enc := f.enc.summary()) is not None:
            out["encrypted"] = enc
        return out
