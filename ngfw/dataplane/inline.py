"""Inline per-packet decision logic for the NFQUEUE data plane.

This is the brain the kernel consults for each not-yet-classified packet. It is deliberately
cheap and deterministic so it can run in the packet path:

1. If the firewall already has a verdict for the source (an existing enforced rule), apply it —
   DROP for BLOCK/ISOLATE, probabilistic drop for RATE_LIMIT. (Normally the kernel enforces
   these at line rate before the packet ever reaches us; this is a correctness backstop.)
2. On the first packet of a new flow, run the deterministic :class:`ProtectionEngine`. If it
   trips (scan/flood/brute-force), install an nftables rule via the Enforcer — so every
   subsequent packet of that source is dropped by the kernel at line rate — and drop this one.
3. Otherwise ACCEPT, while aggregating the flow; completed flows are handed to ``on_flow`` for
   asynchronous ML scoring (which installs its own rules the kernel then enforces inline).

Heavy ML inference never runs in the packet path — it needs whole-flow features and would blow
the latency budget. The deterministic layer is the inline enforcer; the ML layer enforces
"inline" via the rules it installs. Pure Python and unit-tested with synthetic packets.
"""
from __future__ import annotations

import logging
import random

from ..firewall.enforcer import Enforcer, Rule, RuleError
from ..firewall.protections import ProtectionConfig, ProtectionEngine
from .flowtracker import FlowTracker, Packet

log = logging.getLogger("ngfw.inline")

VERDICT_ACCEPT, VERDICT_DROP = "ACCEPT", "DROP"


class InlineEngine:
    def __init__(self, enforcer: Enforcer | None = None, protection: ProtectionEngine | None = None,
                 on_flow=None, tracker: FlowTracker | None = None, rate_limit_drop_prob: float = 0.5,
                 rng: random.Random | None = None, safety=None):
        self.safety = safety    # SafetyController: shadow mode and guardrails apply inline too
        self.fw = enforcer or Enforcer()
        self.protect = protection or ProtectionEngine(ProtectionConfig.from_env())
        self.tracker = tracker or FlowTracker()
        self.on_flow = on_flow
        self.rate_limit_drop_prob = rate_limit_drop_prob
        self._rng = rng or random.Random()
        self.stats = {"packets": 0, "accepted": 0, "dropped": 0, "rule_drops": 0, "protection_drops": 0,
                      "flows_emitted": 0, "suppressed": 0, "callback_errors": 0}

    def _rate_drop(self) -> bool:
        return self._rng.random() < self.rate_limit_drop_prob

    def _install(self, v, src: str) -> bool:
        """Install a protection rule unless shadow mode or a guardrail refuses it."""
        try:
            rule = Rule(v.action, src_ip=src, reason=v.reason, source="protection-inline",
                        ttl_seconds=v.ttl_seconds)
            if self.safety is not None and not self.safety.gate_rule(rule.action, [rule.src_ip])[0]:
                self.stats["suppressed"] += 1
                return False
            self.fw.add(rule)
            return True
        except RuleError:       # for example a management address
            self.stats["suppressed"] += 1
            return False

    def _emit(self, flow: dict) -> None:
        self.stats["flows_emitted"] += 1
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
        # 1) already-enforced rule for this source/flow
        r = self.fw.check(p.src, p.dst, p.dport, p.proto)
        if r is not None:
            if r.action in ("BLOCK", "ISOLATE") or (r.action == "RATE_LIMIT" and self._rate_drop()):
                self.stats["dropped"] += 1
                self.stats["rule_drops"] += 1
                return VERDICT_DROP

        # 2/3) aggregate; run deterministic protection on the first packet of a new flow
        is_new, completed = self.tracker.observe(p)
        if completed is not None:
            self._emit(completed)

        if is_new:
            feats = {
                "proto_tcp": 1.0 if p.proto == "tcp" else 0.0, "proto_udp": 1.0 if p.proto == "udp" else 0.0,
                "fwd_pkts": 1, "bwd_pkts": 0, "fwd_bytes": float(p.length), "bwd_bytes": 0.0,
                "syn_cnt": 1 if p.syn else 0, "ack_cnt": 1 if p.ack else 0,
            }
            v = self.protect.check(p.src, p.dst, p.dport, feats, ts=p.ts)
            if v is not None and self._install(v, p.src):
                if v.action in ("BLOCK", "ISOLATE") or (v.action == "RATE_LIMIT" and self._rate_drop()):
                    self.stats["dropped"] += 1
                    self.stats["protection_drops"] += 1
                    return VERDICT_DROP

        self.stats["accepted"] += 1
        return VERDICT_ACCEPT

    def housekeeping(self, now: float) -> int:
        """Flush idle flows to the ML path and expire rules. Returns flows flushed."""
        flushed = self.tracker.prune_idle(now)
        for f in flushed:
            self._emit(f)
        self.fw.expire()
        self.protect.housekeeping(now)
        return len(flushed)
