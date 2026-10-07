"""Safe automation controls for SOAR / enforcement.

Automated blocking is dangerous: a false isolate on a critical server is an outage the
firewall caused. This module adds the controls a real deployment needs before it lets AI act:

* **Guardrails** - hard rules that no model can override: never isolate/block protected
  assets (core DB, domain controllers, the gateway itself) automatically; cap how many
  isolations can happen in a short window (blast-radius limit); never block an allow-listed IP.
* **Approval queue** - destructive actions (isolate host, revoke sessions, block internal
  host) can be set to require a human analyst's approval; until approved they are proposed,
  not executed. Non-destructive actions (rate-limit, block external scanner) auto-execute.
* **Mode** - ``shadow`` (decide and log, never enforce), ``assisted`` (auto-execute safe
  actions, queue destructive ones), ``autonomous`` (auto-execute all within guardrails).
* **Rollback** - every executed action records how to undo it; one call reverts an incident.
"""
from __future__ import annotations

import ipaddress
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field

DESTRUCTIVE = {"isolate_internal_host", "revoke_user_sessions", "block_destination",
               "rate_limit_internal_host", "block_source_to_service"}


@dataclass
class Guardrails:
    protected_cidrs: list[str] = field(default_factory=lambda: ["10.30.0.0/24"])  # databases
    protected_ips: list[str] = field(default_factory=list)
    allowlist_ips: list[str] = field(default_factory=list)  # never block these (e.g. monitoring, DNS)
    max_isolations_per_5min: int = 5
    max_blocks_per_min: int = 60

    def __post_init__(self):
        self._nets = [ipaddress.ip_network(c) for c in self.protected_cidrs]
        self._iso = deque(maxlen=200)
        self._blk = deque(maxlen=2000)

    def _protected(self, ip: str) -> bool:
        if ip in self.protected_ips:
            return True
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in self._nets)

    def check(self, action: str, target_ip: str | None) -> tuple[bool, str]:
        now = time.time()
        if target_ip and target_ip in self.allowlist_ips:
            return False, f"{target_ip} is allow-listed; refusing to {action}"
        if action == "isolate_internal_host":
            if target_ip and self._protected(target_ip):
                return False, f"{target_ip} is a protected asset; isolation requires manual action"
            self._iso = deque([t for t in self._iso if now - t < 300], maxlen=200)
            if len(self._iso) >= self.max_isolations_per_5min:
                return False, "blast-radius limit: too many isolations in 5 min (possible attack/false-positive storm)"
            self._iso.append(now)
        if action in ("block_source", "block_destination"):
            if target_ip and self._protected(target_ip):
                return False, f"{target_ip} is a protected asset; refusing automated block"
            self._blk = deque([t for t in self._blk if now - t < 60], maxlen=2000)
            if len(self._blk) >= self.max_blocks_per_min:
                return False, "rate cap: too many blocks per minute"
            self._blk.append(now)
        return True, "ok"


@dataclass
class PendingAction:
    id: str
    playbook: str
    action: str
    params: dict
    event: dict
    proposed_at: float
    status: str = "pending"  # pending | approved | rejected | executed
    approver: str | None = None
    result: str | None = None

    def to_dict(self):
        return asdict(self)


class SafetyController:
    MODES = ("shadow", "assisted", "autonomous")

    def __init__(self, mode: str = "assisted", guardrails: Guardrails | None = None, store=None):
        self.mode = mode if mode in self.MODES else "assisted"
        self.guardrails = guardrails or Guardrails()
        self.store = store
        self.pending: dict[str, PendingAction] = {}
        self.rollback_log: deque = deque(maxlen=1000)
        self.blocked_by_guardrail: deque = deque(maxlen=500)

    def decide(self, action: str, params: dict, event: dict) -> tuple[str, PendingAction | None]:
        """Returns (disposition, pending?) where disposition is execute | queue | skip."""
        target = self._target(action, params, event)
        ok, why = self.guardrails.check(action, target)
        if not ok:
            self.blocked_by_guardrail.append({"action": action, "target": target, "reason": why, "ts": time.time()})
            return "skip", None
        if self.mode == "shadow":
            return "skip", None
        if self.mode == "assisted" and action in DESTRUCTIVE:
            pa = PendingAction(id=f"appr-{uuid.uuid4().hex[:8]}", playbook=event.get("playbook_id", "?"),
                               action=action, params=params, event={k: event.get(k) for k in
                               ("flow_id", "label", "src_ip", "dst_ip", "user", "confidence")},
                               proposed_at=time.time())
            self.pending[pa.id] = pa
            if self.store:
                self.store.hset("approvals", pa.id, pa.to_dict(), ttl=86400)
            return "queue", pa
        return "execute", None

    def _target(self, action: str, params: dict, event: dict) -> str | None:
        internal = event.get("src_ip", "")
        if action in ("isolate_internal_host", "rate_limit_internal_host", "revoke_user_sessions"):
            return internal if str(internal).startswith("10.") else event.get("dst_ip")
        if action in ("block_destination",):
            return event.get("dst_ip")
        return event.get("src_ip")

    def approve(self, action_id: str, approver: str) -> PendingAction | None:
        pa = self.pending.get(action_id) or (PendingAction(**self.store.hget("approvals", action_id))
                                             if self.store and self.store.hget("approvals", action_id) else None)
        if pa and pa.status == "pending":
            pa.status, pa.approver = "approved", approver
            self.pending[action_id] = pa
            if self.store:
                self.store.hset("approvals", action_id, pa.to_dict(), ttl=86400)
        return pa

    def reject(self, action_id: str, approver: str) -> PendingAction | None:
        pa = self.pending.get(action_id)
        if pa:
            pa.status, pa.approver = "rejected", approver
        return pa

    def list_pending(self) -> list[dict]:
        src = self.store.hvals("approvals") if self.store else [p.to_dict() for p in self.pending.values()]
        return [p for p in src if p.get("status") == "pending"]

    def record_rollback(self, incident: str, rule_ids: list[str], revoked_user: str | None) -> None:
        self.rollback_log.append({"incident": incident, "rule_ids": rule_ids, "user": revoked_user, "ts": time.time()})

    def rollback(self, incident: str, enforcer) -> dict:
        undone = 0
        for entry in list(self.rollback_log):
            if entry["incident"] == incident:
                for rid in entry["rule_ids"]:
                    if enforcer.remove(rid):
                        undone += 1
        return {"incident": incident, "rules_removed": undone}
