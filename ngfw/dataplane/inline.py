"""Inline per-packet decision logic for the NFQUEUE data plane.

This is the brain the kernel consults for each not-yet-classified packet. It is deliberately
cheap and deterministic so it can run in the packet path:

1. If the firewall already has a verdict for the source (an existing enforced rule), apply it —
   DROP for BLOCK/ISOLATE, probabilistic drop for RATE_LIMIT. (Normally the kernel enforces
   these at line rate before the packet ever reaches us; this is a correctness backstop.)
2. Follow each TCP handshake and tell :class:`ProtectionEngine` how it *turned out*. If a scan or
   flood rule trips, install an nftables rule via the Enforcer, so the kernel drops every later
   packet of that source. Trusted devices are always exempt. A first packet alone is never
   evidence: opening many connections is normal.
3. Otherwise ACCEPT, while aggregating the flow. Completed flows go to ``on_flow``, and the API
   applies the slower rules (brute force, slow scans, DNS) and the AI models.

Each decision goes to ``on_event`` for the audit log. This module never waits for the network.

Heavy ML inference never runs in the packet path — it needs whole-flow features and would blow
the latency budget. The deterministic layer is the inline enforcer; the ML layer enforces
"inline" via the rules it installs. Pure Python and unit-tested with synthetic packets.
"""
from __future__ import annotations

import logging
import random
import time
from collections import Counter

from ..firewall.enforcer import Enforcer, Rule, RuleError
from ..firewall.protections import ProtectionConfig, ProtectionEngine
from ..soar.safety import AWAITING
from .flowtracker import FlowTracker, Packet

log = logging.getLogger("ngfw.inline")

VERDICT_ACCEPT, VERDICT_DROP = "ACCEPT", "DROP"
OVERLOAD_S = 10.0       # how long after the last skipped packet failures are still not trusted


class InlineEngine:
    def __init__(self, enforcer: Enforcer | None = None, protection: ProtectionEngine | None = None,
                 on_flow=None, tracker: FlowTracker | None = None, rate_limit_drop_prob: float = 0.5,
                 rng: random.Random | None = None, safety=None, trusted=None, on_event=None):
        self.trusted = trusted or (lambda ip: False)
        self.on_event = on_event
        self.icmp: Counter = Counter()              # ICMP packets by source since the last report
        self._observed: float | None = None
        self._overload: tuple[float, float] | None = None       # (first seen, last seen)
        self._reported: dict[tuple, float] = {}
        self.safety = safety    # SafetyController: shadow mode and guardrails apply inline too
        self.fw = enforcer or Enforcer()
        self.protect = protection or ProtectionEngine(ProtectionConfig.from_env())
        self.tracker = tracker or FlowTracker(signals=True)
        if self.tracker.signals is None:
            raise ValueError("the inline engine needs a FlowTracker with signals=True")
        self.on_flow = on_flow
        self.rate_limit_drop_prob = rate_limit_drop_prob
        self._rng = rng or random.Random()
        self.stats = {"packets": 0, "accepted": 0, "dropped": 0, "rule_drops": 0, "protection_drops": 0,
                      "flows_emitted": 0, "suppressed": 0, "awaiting_approval": 0, "callback_errors": 0, "events_skipped": 0}

    def _rate_drop(self) -> bool:
        return self._rng.random() < self.rate_limit_drop_prob

    def _install(self, v, src: str) -> bool:
        """Install a protection rule unless shadow mode or a guardrail refuses it."""
        if v.action == "MONITOR":
            self._decision(v, src, "alert_only")
            return False
        try:
            rule = Rule(v.action, src_ip=src, reason=v.reason, source="protection-inline",
                        ttl_seconds=v.ttl_seconds)
            if self.safety is not None:
                ok, why = self.safety.gate_rule(rule.action, [rule.src_ip], event={
                    "label": v.label, "src_ip": src, "detector": v.detector, "reason": v.reason})
                if not ok:
                    waiting = why.startswith(AWAITING)
                    self.stats["awaiting_approval" if waiting else "suppressed"] += 1
                    self._decision(v, src, "awaiting_approval" if waiting else "suppressed", detail=why)
                    return False
            rule = self.fw.add(rule)
        except RuleError as e:       # for example a management address
            self.stats["suppressed"] += 1
            self._decision(v, src, "suppressed", detail=str(e))
            return False
        self._decision(v, src, self.fw.enforcement(rule.rule_id), rule.rule_id, self.fw.kernel_error)
        return True

    def _decision(self, v, src: str, enforcement: str, rule_id: str | None = None, detail: str | None = None) -> None:
        """Report a decision for auditing, at most once a minute for each source, rule and result."""
        if self.on_event is None:
            return
        key, now = (src, v.detector, enforcement), time.monotonic()
        if now - self._reported.get(key, -1e9) < 60:
            return
        if len(self._reported) > 10_000:
            self._reported = {k: t for k, t in self._reported.items() if now - t < 60}
            if len(self._reported) > 10_000:
                self.stats["events_skipped"] += 1
                return
        self._reported[key] = now
        self.on_event({"ts": time.time(), "src_ip": src, "action": v.action, "label": v.label,
                       "detector": v.detector, "reason": v.reason[:500], "enforcement": enforcement,
                       "rule_id": rule_id, "detail": (detail or "")[:300] or None})

    def _signals(self) -> list[tuple]:
        """Feed handshake news to the rules. Returns the (verdict, source) pairs that tripped."""
        todo: list[tuple] = self.tracker.signals or []
        out: list[tuple] = []
        self.tracker.signals = []
        for kind, key, ts in todo:
            src, dst, _, dport, _ = key
            blind = self.degraded(ts)
            if kind != "attempt":
                v = self.protect.resolve(key, src, "forgotten" if blind else kind, ts)
            elif self.fw.is_mgmt(src) or self.trusted(src):
                continue
            else:
                v = self.protect.attempt(key, src, dst, dport, ts)
                if blind and v is not None and v.detector != "conn_flood":
                    v = None        # a count of SYNs is still right, but missing replies are not evidence
            if v is not None:
                out.append((v, src))
        return out

    def overloaded(self, now: float) -> None:
        """Some packets skipped inspection. We may have missed replies, so failures prove nothing."""
        first = self._overload[0] if self._overload and now - self._overload[1] < OVERLOAD_S else now - 2
        self._overload = (first, now)

    def degraded(self, now: float) -> bool:
        return self._overload is not None and now - self._overload[1] < OVERLOAD_S

    def observations(self, now: float) -> list[dict]:
        """Every five seconds: idle connections and ICMP volume. The API decides what they mean."""
        if self._observed is None:
            self._observed = now
        seconds = now - self._observed
        if seconds < 5:
            return []
        # while overloaded we may have missed the server's data, so an open connection can look idle
        obs = [o for o in self.tracker.observations(now, self.icmp, seconds)
               if o["kind"] != "stalled" or not self.degraded(now)]
        self.icmp.clear()
        self._observed = now
        return obs

    def _emit(self, flow: dict) -> None:
        self.stats["flows_emitted"] += 1
        if self._overload:
            start, end = flow["ts"], flow["ts"] + flow["features"]["duration_ms"] / 1000
            if start <= self._overload[1] + 2 and end >= self._overload[0] - 2:
                flow["partial"] = True          # neither the rules nor the model may judge it
        if self.on_flow is None:
            return
        try:
            self.on_flow(flow)
        except Exception as e:  # the slow path must never break the packet path
            self.stats["callback_errors"] += 1
            log.warning("flow callback failed: %s", e)

    def on_packet(self, p: Packet) -> str:
        self.stats["packets"] += 1
        # management traffic is never dropped here, matching the kernel chain
        if self.fw.is_mgmt(p.src) or self.fw.is_mgmt(p.dst):
            self.stats["accepted"] += 1
            return VERDICT_ACCEPT
        # 1) already-enforced rule for this source/flow. The kernel runs first and has already
        #    applied every rule, so this only covers the moment before a new rule takes effect.
        r = self.fw.check(p.src, p.dst, p.dport, p.proto)
        if r is not None:
            if r.action in ("BLOCK", "ISOLATE") or (r.action == "RATE_LIMIT" and self._rate_drop()):
                self.stats["dropped"] += 1
                self.stats["rule_drops"] += 1
                return VERDICT_DROP

        # 2/3) aggregate the flow, and judge finished (or timed-out) handshakes
        _, completed = self.tracker.observe(p)
        if completed is not None:
            self._emit(completed)
        self.tracker.check_handshakes(p.ts)
        drop = False
        for v, src in self._signals():
            # only the source that tripped a rule loses this packet, never whoever sent it
            if not self.trusted(src) and self._install(v, src) and src == p.src:
                drop = drop or v.action in ("BLOCK", "ISOLATE") or (v.action == "RATE_LIMIT" and self._rate_drop())
        if drop:
            self.stats["dropped"] += 1
            self.stats["protection_drops"] += 1
            return VERDICT_DROP

        self.stats["accepted"] += 1
        return VERDICT_ACCEPT

    def housekeeping(self, now: float) -> int:
        """Flush idle flows to the ML path and expire rules. Returns flows flushed."""
        self.tracker.check_handshakes(now)      # scans must be caught even if no more packets arrive
        for v, src in self._signals():
            if not self.trusted(src):
                self._install(v, src)
        flushed = self.tracker.prune_idle(now)
        for f in flushed:
            self._emit(f)
        self.fw.expire()
        self.protect.housekeeping(now)
        return len(flushed)
