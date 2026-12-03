"""Deterministic protection rules: behaviour over time, independent of the AI models.

Rules judge a source by how its connections **turned out**, never by first packets. Opening many
connections is normal (one web page can contact 30 servers); having them fail is not.

* ``PORTSCAN``   - many distinct ports or hosts that refused, ignored or got no data from the source
* ``SLOW_SCAN``  - the same at any speed (below). Alerts only, unless configured otherwise
* ``SYN_FLOOD``  - many handshakes that the source never completed
* ``CONN_FLOOD`` - a very high rate of new TCP connections from one source
* ``UDP_FLOOD``  - many UDP flows that got no answer (answered DNS queries do not count)
* ``BRUTEFORCE`` - many *short* sessions to an interactive login service (SSH, RDP, FTP, ...)
* ``AUTH_CHURN`` - very many connections to a database, directory or file service. Alerts only,
  because connection pools look the same
* ``SLOWLORIS``  - many open connections to one service that stay idle (no reply, almost no data).
  Alerts only, unless configured otherwise: long polling by many people behind one address, or an
  application that waits on slow replies, can look the same
* ``ICMP_FLOOD`` - a very high rate of ICMP from one source
* ``DNS_TUNNEL`` - many different long, random-looking names under one domain. Alerts only
* ``UDP_FLOW_FLOOD`` - one UDP flow with a very high packet rate and no answer (a flood that keeps its
  ports, so ``UDP_FLOOD``, which counts flows, does not see it)
* ``TARGET_FLOOD`` - very many new TCP connections from one source to one server and port
* ``SLOW_REQUEST`` - many long connections from one source to one service that send almost nothing
  and get almost nothing back (Slow POST, Slowloris). Alerts only, unless configured otherwise
* ``BRUTEFORCE_SUSPECT`` - fewer short login sessions than ``BRUTEFORCE`` needs, over a longer time.
  Alerts only
* ``REQUEST_FLOOD`` - several connections from one source to one service, each carrying many requests
  quickly (a flood inside a few kept-alive connections). A request is counted when the client sends data
  after the server has. Alerts only, unless configured otherwise: an API client with a busy connection
  pool can look the same
* ``ACK_SCAN`` - many targets that answered a source's mid-connection packet (no handshake, no data) with
  a reset: they had no such connection, as in an ACK scan. Alerts only, because the source is easy to fake

**Slow scans.** This is a cumulative-sum variant of Threshold Random Walk (Jung et al., IEEE S&P
2004). Each target (host, port and protocol) counts once, on first contact: a failure (for UDP, no
answer) adds one point and a success removes one, but never below zero. There is no time window, so slowing down does not help.
Because of the changes, the paper's error guarantees do not apply here.

**Known limits.** Slowloris spread over many sources, or with few connections from each, is not caught.
Nor is a slow request that gets part of its reply. A scan split over many sources, or one that mixes in as many successful *new*
targets as failures, is not caught. A UDP flood inside one flow is seen only when the flow ends. A TCP
flood inside kept-alive connections is seen only when a connection closes or reaches 10,000 packets, and
not at all below ``request_flood_rate`` requests a second on each connection, or with fewer than
``request_flood_turns`` requests on each. An ACK scan is seen only from inline or capture sensors (it is
an observation, not a finished flow). Memory is bounded, so
a flood of spoofed sources can push out older ones. NAT makes many users look like one source.

State is per source and in memory. ``check`` takes finished flows (the API). ``attempt`` and
``resolve`` take live handshakes (inline mode), which can react before a flow finishes.
"""
from __future__ import annotations

import math
import time
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field, fields

FAILED = ("refused", "unanswered", "half_open")
OUTCOMES = ("established", "empty", *FAILED, "answered", "one_way")


# Labels reuse ngfw.data.schema.ATTACK_CLASSES so dashboards/metrics stay consistent.
@dataclass(frozen=True)
class Verdict:
    action: str          # BLOCK | RATE_LIMIT | MONITOR (MONITOR alerts and installs nothing)
    label: str           # PORTSCAN | DDOS | DOS | BRUTEFORCE | DNS_TUNNEL
    reason: str          # human-readable, goes into the rule + audit trail
    ttl_seconds: int
    detector: str        # which rule tripped (for metrics/forensics)


def _ports(*p) -> frozenset:
    return field(default_factory=lambda: frozenset(p))


@dataclass
class ProtectionConfig:
    enabled: bool = True
    window_s: float = 10.0                 # sliding window for scan/flood detectors
    scan_distinct_ports: int = 15
    scan_distinct_hosts: int = 15
    scan_probe_max_pkts: int = 4           # only for collectors that do not report outcomes
    scan_probe_max_bytes: float = 600.0
    slow_scan_failures: int = 12           # net failed first contacts; 0 turns the detector off
    slow_scan_memory_s: float = 86400.0
    slow_scan_action: str = "MONITOR"      # MONITOR or BLOCK
    # volumetric floods
    syn_flood_count: int = 100             # uncompleted handshakes in window
    conn_flood_count: int = 400            # new TCP connections in window
    udp_flood_count: int = 200             # unanswered UDP flows in window
    odd_flags_count: int = 20       # alerts only, because the source of such packets is easy to fake
    icmp_flood_pps: int = 200
    # idle connections from one source to one service, each open for at least 10 seconds
    slowloris_count: int = 40
    slowloris_action: str = "MONITOR"      # MONITOR or BLOCK
    # credential brute force
    brute_force_count: int = 12
    brute_force_window_s: float = 30.0
    brute_force_max_bytes: float = 8000.0  # a failed login is a short session
    auth_ports: frozenset = _ports(21, 22, 23, 3389, 5900)
    # Clients of these pool and reopen connections, so they need far more evidence.
    service_auth_ports: frozenset = _ports(25, 110, 143, 389, 445, 636, 1433, 3306, 5432, 6379)
    service_auth_count: int = 120
    # DNS tunnelling: distinct long names under one parent domain
    dns_unique_names: int = 30             # every name a flow carries counts, not only its first
    dns_window_s: float = 60.0
    # one UDP flow: packets and packets a second, with no answer
    udp_flow_flood_pkts: int = 500
    udp_flow_flood_pps: float = 100.0
    # new TCP connections from one source to one server and port
    target_flood_count: int = 100
    # long, nearly silent connections to one service: each at least slow_request_min_s long, the client
    # sending under slow_request_max_bps bytes a second and the server under 4 KiB in all
    slow_request_count: int = 30
    slow_request_window_s: float = 60.0
    slow_request_min_s: float = 10.0
    slow_request_max_bps: float = 64.0
    slow_request_action: str = "MONITOR"   # MONITOR or BLOCK
    # short login sessions, alert only
    brute_suspect_count: int = 6
    brute_suspect_window_s: float = 60.0
    # many requests on kept-alive connections: a connection is busy with at least request_flood_turns
    # requests at request_flood_rate a second or more. Alert on request_flood_conns busy connections to
    # one service within request_flood_window_s, or one busy connection with request_flood_single requests
    request_flood_turns: int = 25
    request_flood_rate: float = 6.0
    request_flood_conns: int = 3
    request_flood_single: int = 300
    request_flood_window_s: float = 60.0
    request_flood_action: str = "MONITOR"  # MONITOR or RATE_LIMIT
    # distinct targets that answered a mid-connection packet with a reset, in one sensor observation
    ack_scan_targets: int = 15
    # enforcement
    block_ttl_s: int = 1800
    rate_limit_ttl_s: int = 600
    # robustness: cap tracked state so a spoofed-source flood cannot exhaust memory
    max_sources: int = 50000
    max_window: int = 5000                 # entries kept per source and detector
    max_targets: int = 1024                # first contacts remembered per source

    @classmethod
    def from_env(cls, env: dict | None = None) -> "ProtectionConfig":
        """``NGFW_PROT_<NAME>`` overrides a number. An invalid value stops startup."""
        import os
        e = env if env is not None else os.environ
        c = cls(enabled=e.get("NGFW_PROTECTIONS", "1") != "0")
        for f in fields(cls):
            v = e.get(f"NGFW_PROT_{f.name.upper()}")
            kind = type(getattr(c, f.name))
            if v is None or kind not in (int, float):
                continue
            try:
                n = kind(v)
            except ValueError:
                raise ValueError(f"NGFW_PROT_{f.name.upper()} must be a number, not {v!r}") from None
            if not math.isfinite(n) or n < (0 if f.name == "slow_scan_failures" else 1):
                raise ValueError(f"NGFW_PROT_{f.name.upper()} is out of range: {v}")
            setattr(c, f.name, n)
        c.slow_scan_action = e.get("NGFW_PROT_SLOW_SCAN_ACTION", c.slow_scan_action).upper()
        c.slowloris_action = e.get("NGFW_PROT_SLOWLORIS_ACTION", c.slowloris_action).upper()
        c.slow_request_action = e.get("NGFW_PROT_SLOW_REQUEST_ACTION", c.slow_request_action).upper()
        c.request_flood_action = e.get("NGFW_PROT_REQUEST_FLOOD_ACTION", c.request_flood_action).upper()
        for name in ("slow_scan_action", "slowloris_action", "slow_request_action"):
            if getattr(c, name) not in ("MONITOR", "BLOCK"):
                raise ValueError(f"NGFW_PROT_{name.upper()} must be MONITOR or BLOCK")
        if c.request_flood_action not in ("MONITOR", "RATE_LIMIT"):
            raise ValueError("NGFW_PROT_REQUEST_FLOOD_ACTION must be MONITOR or RATE_LIMIT")
        return c


@dataclass
class _SrcState:
    conns: deque                                  # ts of each new TCP connection
    udp: deque                                    # ts of each unanswered UDP flow
    probes: deque                                 # (ts, dst, port, uncompleted handshake)
    auth: deque                                   # (ts, port)
    service: deque                                # (ts, port)
    dns: deque                                    # (ts, parent domain, name)
    pending: dict = field(default_factory=dict)   # open handshakes: key -> (dst, port)
    targets: dict = field(default_factory=dict)   # (dst, port) -> deque of new-connection times
    slow: dict = field(default_factory=dict)      # (dst, port) -> deque of slow-connection end times
    busy: dict = field(default_factory=dict)      # (dst, port) -> deque of busy-connection end times
    suspect: deque = field(default_factory=deque) # ts of short login sessions, for the alert tier
    ports: dict = field(default_factory=dict)     # dst -> Counter of ports being probed or pending
    last: float = 0.0


@dataclass
class _Slow:
    points: int = 0
    seen: "OrderedDict[tuple, None]" = field(default_factory=OrderedDict)
    last: float = 0.0


def _num(feats, key, default=0.0) -> float:
    try:
        v = feats.get(key, default)
        v = float(v) if v is not None else float(default)
        return v if math.isfinite(v) else float(default)
    except (TypeError, ValueError):
        return float(default)


def _entropy(s: str) -> float:
    return -sum(n / len(s) * math.log2(n / len(s)) for n in Counter(s).values()) if s else 0.0


class ProtectionEngine:
    """Deterministic, stateful, per-source attack detection. Pure Python, no model, no I/O."""

    def __init__(self, config: ProtectionConfig | None = None):
        self.cfg = config or ProtectionConfig()
        self._src: "OrderedDict[str, _SrcState]" = OrderedDict()
        self._slow: "OrderedDict[str, _Slow]" = OrderedDict()
        self.stats = {"PORTSCAN": 0, "SLOW_SCAN": 0, "SYN_FLOOD": 0, "CONN_FLOOD": 0, "UDP_FLOOD": 0,
                      "BRUTEFORCE": 0, "AUTH_CHURN": 0, "DNS_TUNNEL": 0, "SLOWLORIS": 0, "ICMP_FLOOD": 0,
                      "STEALTH_SCAN": 0, "UDP_FLOW_FLOOD": 0, "TARGET_FLOOD": 0, "SLOW_REQUEST": 0,
                      "BRUTEFORCE_SUSPECT": 0, "REQUEST_FLOOD": 0, "ACK_SCAN": 0}

    # -- state ---------------------------------------------------------------------------
    def _state(self, src: str, ts: float) -> _SrcState:
        st = self._src.get(src)
        if st is None:
            if len(self._src) >= self.cfg.max_sources:
                self._src.popitem(last=False)     # LRU evict — bounded memory
            n = self.cfg.max_window
            # probes is bounded by hand, because dropping an entry must also update ``ports``
            st = self._src[src] = _SrcState(deque(maxlen=n), deque(maxlen=n), deque(), deque(maxlen=n),
                                            deque(maxlen=n), deque(maxlen=n))
        else:
            self._src.move_to_end(src)
        st.last = max(st.last, ts)
        return st

    @staticmethod
    def _prune(dq: deque, cutoff: float) -> None:
        while dq and (dq[0][0] if isinstance(dq[0], tuple) else dq[0]) < cutoff:
            dq.popleft()

    @staticmethod
    def _count_port(st: _SrcState, dst: str, port: int, step: int) -> None:
        c = st.ports.setdefault(dst, Counter())
        c[port] += step
        if c[port] <= 0:
            del c[port]
        if not c:
            del st.ports[dst]

    def _add_probe(self, st: _SrcState, ts: float, dst: str, port: int, half_open: bool) -> None:
        st.probes.append((ts, dst, port, half_open))
        self._count_port(st, dst, port, 1)
        while st.probes and (st.probes[0][0] < ts - self.cfg.window_s or len(st.probes) > self.cfg.max_window):
            _, d, p, _ = st.probes.popleft()
            self._count_port(st, d, p, -1)

    def _verdict(self, stat: str, action: str, label: str, reason: str) -> Verdict:
        self.stats[stat] += 1
        ttl = self.cfg.rate_limit_ttl_s if action == "RATE_LIMIT" else self.cfg.block_ttl_s
        return Verdict(action, label, reason, ttl, stat.lower())

    # -- detectors -----------------------------------------------------------------------
    def _scan_or_flood(self, st: _SrcState) -> Verdict | None:
        cfg = self.cfg
        if len(st.probes) >= min(cfg.scan_distinct_ports, cfg.scan_distinct_hosts, cfg.syn_flood_count):
            ports, hosts = {p for _, _, p, _ in st.probes}, {d for _, d, _, _ in st.probes}
            if len(ports) >= cfg.scan_distinct_ports or len(hosts) >= cfg.scan_distinct_hosts:
                return self._verdict("PORTSCAN", "BLOCK", "PORTSCAN",
                                     f"port scan: {len(ports)} ports / {len(hosts)} hosts failed or sent no data "
                                     f"in {cfg.window_s:.0f}s")
            half = sum(1 for e in st.probes if e[3])
            if half >= cfg.syn_flood_count:
                return self._verdict("SYN_FLOOD", "BLOCK", "DDOS",
                                     f"SYN flood: {half} uncompleted handshakes in {cfg.window_s:.0f}s")
        return None

    def _conn_flood(self, st: _SrcState, ts: float, dst: str = "", port: int = 0) -> Verdict | None:
        cfg = self.cfg
        st.conns.append(ts)
        self._prune(st.conns, ts - cfg.window_s)
        if len(st.conns) >= cfg.conn_flood_count:
            return self._verdict("CONN_FLOOD", "RATE_LIMIT", "DOS",
                                 f"connection flood: {len(st.conns)} conns in {cfg.window_s:.0f}s")
        if not dst:
            return None
        # Browsing spreads connections over many servers; a flood hammers one.
        dq = st.targets.get((dst, port))
        if dq is None:
            if len(st.targets) >= cfg.max_targets:
                for k in [k for k, q in st.targets.items() if not q or q[-1] < ts - cfg.window_s]:
                    del st.targets[k]
                if len(st.targets) >= cfg.max_targets:
                    st.targets.pop(next(iter(st.targets)))
            dq = st.targets[(dst, port)] = deque(maxlen=cfg.max_window)
        dq.append(ts)
        self._prune(dq, ts - cfg.window_s)
        if len(dq) >= cfg.target_flood_count:
            dq.clear()
            return self._verdict("TARGET_FLOOD", "RATE_LIMIT", "DOS",
                                 f"connection flood: {cfg.target_flood_count} new connections to {dst} port {port} "
                                 f"in {cfg.window_s:.0f}s")
        return None

    def _slow_request(self, st: _SrcState, dst: str, port: int, ts: float) -> Verdict | None:
        cfg = self.cfg
        dq = st.slow.get((dst, port))
        if dq is None:
            if len(st.slow) >= cfg.max_targets:
                st.slow.pop(next(iter(st.slow)))
            dq = st.slow[(dst, port)] = deque(maxlen=cfg.max_window)
        dq.append(ts)
        self._prune(dq, ts - cfg.slow_request_window_s)
        if len(dq) < cfg.slow_request_count:
            return None
        dq.clear()
        return self._verdict("SLOW_REQUEST", cfg.slow_request_action, "DOS",
                             f"slow requests: {cfg.slow_request_count} long connections to {dst} port {port} that "
                             f"sent and received almost nothing, in {cfg.slow_request_window_s:.0f}s")

    def _request_flood(self, st: _SrcState, dst: str, port: int, turns: int, secs: float, ts: float) -> Verdict | None:
        cfg = self.cfg
        if turns < cfg.request_flood_turns or turns / max(secs, 0.001) < cfg.request_flood_rate:
            return None
        dq = st.busy.get((dst, port))
        if dq is None:
            if len(st.busy) >= cfg.max_targets:
                st.busy.pop(next(iter(st.busy)))
            dq = st.busy[(dst, port)] = deque(maxlen=cfg.max_window)
        dq.append(ts)
        self._prune(dq, ts - cfg.request_flood_window_s)
        if len(dq) < cfg.request_flood_conns and turns < cfg.request_flood_single:
            return None
        n = len(dq)
        dq.clear()
        what = (f"{n} connections" if n >= cfg.request_flood_conns else "one connection") + f" to {dst} port {port}"
        return self._verdict("REQUEST_FLOOD", cfg.request_flood_action, "DOS",
                             f"request flood: {what}, each with at least {cfg.request_flood_turns} requests at "
                             f"{cfg.request_flood_rate:g} or more a second (last: {turns} in {secs:.1f}s)")

    def _slow_scan(self, src: str, dst: str, port: int, failed: bool, ts: float, udp: bool = False) -> Verdict | None:
        cfg = self.cfg
        if not cfg.slow_scan_failures:
            return None
        s = self._slow.get(src)
        if s is not None and ts - s.last > cfg.slow_scan_memory_s:
            del self._slow[src]
            s = None
        if s is None:
            if not failed:
                return None         # a success cannot raise the score, so nothing needs remembering
            if len(self._slow) >= cfg.max_sources:
                self._slow.popitem(last=False)
            s = self._slow[src] = _Slow()
        else:
            self._slow.move_to_end(src)
        target = (dst, port, udp)
        if target in s.seen:        # retrying one dead server is not a scan
            return None
        s.seen[target] = None
        if len(s.seen) > cfg.max_targets:
            s.seen.popitem(last=False)
        s.last = max(s.last, ts)
        s.points = s.points + 1 if failed else max(0, s.points - 1)
        if s.points < cfg.slow_scan_failures:
            return None
        s.points = 0                # alert once, then need the same evidence again
        return self._verdict("SLOW_SCAN", cfg.slow_scan_action, "PORTSCAN",
                             f"slow scan: {cfg.slow_scan_failures} more new targets failed than succeeded")

    def _dns(self, st: _SrcState, name: str, ts: float) -> Verdict | None:
        labels = name.lower().rstrip(".").split(".")
        host = "".join(labels[:-2])
        if len(labels) < 3 or len(host) < 24 or _entropy(host) < 3.0:
            return None
        st.dns.append((ts, ".".join(labels[-2:]), name))
        self._prune(st.dns, ts - self.cfg.dns_window_s)
        if len(st.dns) < self.cfg.dns_unique_names:
            return None
        parent = st.dns[-1][1]
        unique = len({n for _, p, n in st.dns if p == parent})
        if unique < self.cfg.dns_unique_names:
            return None
        st.dns.clear()
        return self._verdict("DNS_TUNNEL", "MONITOR", "DNS_TUNNEL",
                             f"possible DNS tunnel: {unique} long random names under {parent[:100]}")

    # -- live handshakes (inline) --------------------------------------------------------
    def attempt(self, key: tuple, src: str, dst: str, port: int, ts: float) -> Verdict | None:
        """A TCP handshake has started. Its outcome must follow through :meth:`resolve`."""
        if not self.cfg.enabled:
            return None
        st = self._state(src, ts)
        if key not in st.pending:
            st.pending[key] = (dst, port)
            self._count_port(st, dst, port, 1)
        v = self._conn_flood(st, ts, dst, port)
        # No ordinary client has this many *different ports of one host* unresolved at once, so a
        # fast vertical scan is stopped without waiting. Many hosts at once is normal browsing.
        # Outstanding probes expire here, even if no new one has been recorded since.
        while st.probes and st.probes[0][0] < ts - self.cfg.window_s:
            _, d, p, _ = st.probes.popleft()
            self._count_port(st, d, p, -1)
        open_ports = len(st.ports.get(dst, ()))
        if open_ports >= self.cfg.scan_distinct_ports:
            return self._verdict("PORTSCAN", "BLOCK", "PORTSCAN",
                                 f"port scan: {open_ports} ports of {dst} unresolved or failed at once")
        return v

    def resolve(self, key: tuple, src: str, outcome: str, ts: float) -> Verdict | None:
        """A handshake finished. ``forgotten`` (memory limit) counts against nobody."""
        if not self.cfg.enabled:
            return None
        st = self._src.get(src)
        target = st.pending.pop(key, None) if st else None
        if st is None or target is None:
            return None
        dst, port = target
        self._count_port(st, dst, port, -1)
        if outcome not in FAILED:
            return None
        self._add_probe(st, ts, dst, port, outcome != "refused")
        return self._scan_or_flood(st)

    # -- finished flows ------------------------------------------------------------------
    def check(self, src: str, dst: str, port: int, feats, ts: float | None = None, outcome: str | None = None,
              dns_query: str | None = None, dns_queries=None, turns: int | None = None) -> Verdict | None:
        """Record one finished flow and return the most severe verdict it triggers, if any.

        ``outcome`` comes from our own sensors. Without it (other collectors) it is estimated
        from packet counts. ``dns_queries`` lists every distinct name the flow asked, as (time, name),
        and ``turns`` is how many requests it carried (both from our own sensors).
        """
        if not self.cfg.enabled:
            return None
        ts = time.time() if ts is None else float(ts)
        cfg, port = self.cfg, int(port)
        udp = _num(feats, "proto_udp") > 0 and _num(feats, "proto_tcp") <= 0
        bwd = _num(feats, "bwd_pkts")
        pkts = _num(feats, "fwd_pkts") + bwd
        bytes_ = _num(feats, "fwd_bytes") + _num(feats, "bwd_bytes")
        outcome = outcome if outcome in OUTCOMES else None
        half_open = _num(feats, "syn_cnt") >= 1 and _num(feats, "ack_cnt") == 0 and bwd == 0
        small = pkts <= cfg.scan_probe_max_pkts and bytes_ <= cfg.scan_probe_max_bytes
        st = self._state(src, ts)
        found: list[Verdict | None] = []

        if udp:
            unanswered = outcome == "one_way" or (outcome is None and bwd == 0)
            # Multicast and broadcast are never answered, and that is normal
            if not dst.startswith(("224.", "239.", "255.", "ff")) and not dst.endswith(".255"):
                found.append(self._slow_scan(src, dst, port, unanswered, ts, udp=True))
            if unanswered and _num(feats, "fwd_pkts") >= cfg.udp_flow_flood_pkts \
                    and _num(feats, "pkts_per_s") >= cfg.udp_flow_flood_pps:
                found.append(self._verdict("UDP_FLOW_FLOOD", "RATE_LIMIT", "DDOS",
                                           f"UDP flood in one flow: {_num(feats, 'fwd_pkts'):.0f} packets at "
                                           f"{_num(feats, 'pkts_per_s'):.0f} a second to port {port}, no answer"))
            if unanswered:
                st.udp.append(ts)
                self._prune(st.udp, ts - cfg.window_s)
                if len(st.udp) >= cfg.udp_flood_count:
                    found.append(self._verdict("UDP_FLOOD", "RATE_LIMIT", "DDOS",
                                               f"UDP flood: {len(st.udp)} unanswered flows in {cfg.window_s:.0f}s"))
        else:
            if outcome is not None:
                half_open, probe = outcome in ("half_open", "unanswered"), outcome in (*FAILED, "empty")
                failed = True if outcome in FAILED else False if outcome == "established" else None
            else:
                probe = small
                failed = None if small and bwd and not _num(feats, "rst_cnt") else small
            if probe or half_open:
                self._add_probe(st, ts, dst, port, half_open)
                found.append(self._scan_or_flood(st))
            flood = self._conn_flood(st, ts, dst, port)
            # a session that never opened is not a login attempt
            if not (half_open or probe):
                secs = _num(feats, "duration_ms") / 1000.0
                if secs >= cfg.slow_request_min_s and _num(feats, "fwd_data_bytes") / secs < cfg.slow_request_max_bps \
                        and _num(feats, "bwd_data_bytes") < 4096 and _num(feats, "fwd_data_bytes") > 0:
                    found.append(self._slow_request(st, dst, port, ts))
                if port in cfg.auth_ports and bytes_ <= cfg.brute_force_max_bytes:
                    st.suspect.append(ts)
                    self._prune(st.suspect, ts - cfg.brute_suspect_window_s)
                    if len(st.suspect) >= cfg.brute_suspect_count:
                        st.suspect.clear()
                        found.append(self._verdict("BRUTEFORCE_SUSPECT", "MONITOR", "BRUTEFORCE",
                                                   f"possible password guessing: {cfg.brute_suspect_count} short "
                                                   f"login sessions in {cfg.brute_suspect_window_s:.0f}s"))
                for ports, dq, count, stat, action, what in (
                        (cfg.auth_ports, st.auth, cfg.brute_force_count, "BRUTEFORCE", "BLOCK", "brute force"),
                        (cfg.service_auth_ports, st.service, cfg.service_auth_count, "AUTH_CHURN", "MONITOR",
                         "unusual number of logins")):
                    if port in ports and bytes_ <= cfg.brute_force_max_bytes:
                        dq.append((ts, port))
                        self._prune(dq, ts - cfg.brute_force_window_s)
                        if len(dq) >= count:
                            found.append(self._verdict(stat, action, "BRUTEFORCE",
                                                       f"{what}: {len(dq)} short sessions in "
                                                       f"{cfg.brute_force_window_s:.0f}s"))
                            if action == "MONITOR":
                                dq.clear()
            found.append(flood)
            requests = _num({"t": turns}, "t")
            if requests >= 1 and not (half_open or probe):
                found.append(self._request_flood(st, dst, port, int(requests), _num(feats, "duration_ms") / 1000.0, ts))
            if failed is not None:
                found.append(self._slow_scan(src, dst, port, failed, ts))
        if port == 53:
            names = [(ts, dns_query)] if isinstance(dns_query, str) and dns_query else []
            if isinstance(dns_queries, (list, tuple)) and dns_queries:
                names = [(_num({"t": q[0]}, "t", ts), q[1]) for q in dns_queries[:256]
                         if isinstance(q, (list, tuple)) and len(q) == 2 and isinstance(q[1], str) and q[1]]
            for when, name in names:
                found.append(self._dns(st, name[:255], when))
        order = {"BLOCK": 0, "RATE_LIMIT": 1, "MONITOR": 2}
        verdicts = [v for v in found if v is not None]
        return min(verdicts, key=lambda v: order[v.action]) if verdicts else None

    # -- what sensors see that finished flows cannot show ---------------------------------
    def observed(self, kind: str, count: int, seconds: float, dst: str = "", port: int = 0) -> Verdict | None:
        cfg = self.cfg
        if not cfg.enabled:
            return None
        if kind == "stalled" and count >= cfg.slowloris_count:
            return self._verdict("SLOWLORIS", cfg.slowloris_action, "DOS",
                                 f"possible Slowloris: {count} idle open connections to {dst} port {port}, with no "
                                 f"reply for at least {seconds:.0f}s")
        if kind == "odd_flags" and count >= cfg.odd_flags_count:
            return self._verdict("STEALTH_SCAN", "MONITOR", "PORTSCAN", f"possible FIN, NULL or Xmas scan: {count} "
                                 f"packets with impossible TCP flags in {seconds:.0f}s")
        if kind == "reset_probes" and count >= cfg.ack_scan_targets:
            return self._verdict("ACK_SCAN", "MONITOR", "PORTSCAN", f"possible ACK scan: {count} targets answered "
                                 f"packets of connections that never started with a reset, in {seconds:.0f}s")
        if kind == "icmp" and count / seconds >= cfg.icmp_flood_pps:
            return self._verdict("ICMP_FLOOD", "RATE_LIMIT", "DOS", f"ICMP flood: {count / seconds:.0f} packets a second")
        return None

    def housekeeping(self, now: float | None = None) -> int:
        """Drop sources whose windows have fully aged out. Returns number pruned."""
        now = time.time() if now is None else now
        cutoff = now - max(self.cfg.window_s, self.cfg.brute_force_window_s, self.cfg.dns_window_s,
                           self.cfg.slow_request_window_s, self.cfg.brute_suspect_window_s,
                           self.cfg.request_flood_window_s)
        dead = [s for s, st in self._src.items() if st.last < cutoff and not st.pending]
        for s in dead:
            del self._src[s]
        for s in [s for s, v in self._slow.items() if now - v.last > self.cfg.slow_scan_memory_s]:
            del self._slow[s]
        return len(dead)

    @property
    def tracked_sources(self) -> int:
        return len(self._src)
