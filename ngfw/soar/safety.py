"""Safe automation controls for SOAR / enforcement.

Automated blocking is dangerous: a false isolate on a critical server is an outage the
firewall caused. This module adds the controls a real deployment needs before it lets AI act:

* **Guardrails** - hard rules that no model can override: never isolate/block protected
  assets (core DB, domain controllers, the gateway itself) automatically; cap how many
  isolations can happen in a short window (blast-radius limit); never block an allow-listed IP.
* **Approval queue** - destructive actions (isolate host, revoke sessions, block internal
  host) can be set to require a human analyst's approval; until approved they are proposed,
  not executed. Non-destructive actions (rate-limit, block external scanner) auto-execute.
* **Mode** - ``shadow`` (decide and log, never enforce), ``supervised`` (every block or rate
  limit, from a rule or the AI, waits for an analyst), ``assisted`` (auto-execute safe actions,
  queue destructive ones), ``autonomous`` (auto-execute all within guardrails).
* **Rollback** - every executed action records how to undo it; one call reverts an incident.
"""
from __future__ import annotations

import ipaddress
import os
import threading
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field

from ..netutil import is_internal

DESTRUCTIVE = {"isolate_internal_host", "revoke_user_sessions", "block_destination",
               "rate_limit_internal_host", "block_source_to_service"}


# Playbook steps that change nothing on the network or for a user.
HARMLESS = {"open_ticket", "notify", "add_watchlist", "capture_forensics"}

# What gate_rule() says when it has queued a rule for an analyst instead of installing it.
AWAITING = "awaiting analyst approval"
# The playbook step that carries out a detector's rule once an analyst approves it.
RULE_STEP = {"BLOCK": "block_source", "RATE_LIMIT": "rate_limit_source"}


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

    @classmethod
    def from_env(cls) -> "Guardrails":
        """NGFW_PROTECTED_CIDRS and NGFW_ALLOWLIST_IPS are comma separated."""
        def items(name):
            return [v.strip() for v in os.getenv(name, "").split(",") if v.strip()]
        kw = {"protected_cidrs": items("NGFW_PROTECTED_CIDRS")} if os.getenv("NGFW_PROTECTED_CIDRS") else {}
        return cls(allowlist_ips=items("NGFW_ALLOWLIST_IPS"), **kw)

    def check_rule(self, action: str, targets: list[str], budget: bool = True) -> tuple[bool, str]:
        """Guardrails for rules created outside a playbook (protections, policy, intel, ...).

        ``budget=False`` checks everything except the blocks-per-minute cap: a proposal that waits
        for a person blocks nothing, so it must not use up the cap for real blocks.
        """
        for ip in targets:
            if ip in self.allowlist_ips:
                return False, f"{ip} is allow-listed; refusing automated {action}"
            if self._protected(ip):
                return False, f"{ip} is a protected asset; refusing automated {action}"
        if action in ("BLOCK", "ISOLATE") and budget:
            return self._block_budget()
        return True, "ok"

    def _block_budget(self) -> tuple[bool, str]:
        now = time.time()
        self._blk = deque([t for t in self._blk if now - t < 60], maxlen=2000)
        if len(self._blk) >= self.max_blocks_per_min:
            return False, "rate cap: too many blocks per minute"
        self._blk.append(now)
        return True, "ok"

    def check(self, action: str, target_ip: str | None) -> tuple[bool, str]:
        now = time.time()
        if target_ip and target_ip in self.allowlist_ips:
            return False, f"{target_ip} is allow-listed; refusing to {action}"
        if action in ("rate_limit_internal_host", "block_source_to_service", "rate_limit_source") \
                and target_ip and self._protected(target_ip):
            return False, f"{target_ip} is a protected asset; refusing automated {action}"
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
            return self._block_budget()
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
    outcome: str | None = None      # what the step really did (see playbooks.py)
    undone_at: float | None = None  # when an analyst undid it, and what the undo really did
    undo_status: str | None = None

    def to_dict(self):
        return asdict(self)


class SafetyController:
    MODES = ("shadow", "supervised", "assisted", "autonomous")

    def __init__(self, mode: str = "assisted", guardrails: Guardrails | None = None, store=None,
                 ml_trusted: bool = True, ml_scope: str | list | None = None):
        # The bundled model is trained on synthetic traffic and can misjudge real traffic. Unless
        # an operator has validated it on this network (NGFW_ML_ENFORCE=1), its verdicts are
        # recommendations in every mode: disruptive steps wait for approval.
        self.ml_trusted = ml_trusted
        # NGFW_ML_ENFORCE_SCOPE: when set, trusted AI verdicts act alone only on traffic *to* these
        # networks (for example a protected server segment). Everything else stays a recommendation.
        import ipaddress
        parts = ml_scope.split(",") if isinstance(ml_scope, str) else (ml_scope or [])
        self.ml_scope = [ipaddress.ip_network(p.strip(), strict=False) for p in parts if str(p).strip()]
        self.trusted = lambda ip: False     # set by the pipeline: devices an administrator trusts
        self.mode = mode if mode in self.MODES else "assisted"
        self.guardrails = guardrails or Guardrails()
        self.store = store
        self.pending: dict[str, PendingAction] = {}
        self.repeats: dict[str, dict] = {}   # approval id -> later proposals it absorbed (see _note_repeat)
        self.rollback_log: deque = deque(maxlen=1000)
        self.blocked_by_guardrail: deque = deque(maxlen=500)
        self.lock = threading.RLock()

    def gate_rule(self, action: str, targets: list[str], ml: bool = False,
                  event: dict | None = None) -> tuple[bool, str]:
        """Decide whether a rule created outside a playbook may be installed.

        Every automated rule passes through here or :meth:`decide`, so ``shadow`` really means
        nothing is enforced, and no detector can bypass the guardrails. In ``supervised`` mode an
        allowed rule is not installed: it is queued for an analyst, and the reason starts with
        :data:`AWAITING`. ``event`` (its ``label`` and ``src_ip``) says which response to propose.
        """
        with self.lock:
            if self.mode == "shadow":
                return False, "shadow mode: decision recorded, not enforced"
            if ml and not self.ml_allowed(event or {}) and self.mode != "supervised":
                return False, "recommendation only: the AI model has not been validated on this network"
            hit = next((ip for ip in targets if action != "MONITOR" and self.trusted(ip)), None)
            ok, why = ((False, f"{hit} is a trusted device; refusing automated {action}") if hit
                       else self.guardrails.check_rule(action, targets, budget=self.mode != "supervised"))
            if not ok:
                self.blocked_by_guardrail.append({"action": action, "target": ", ".join(targets), "reason": why,
                                                  "ts": time.time()})
                return ok, why
            if self.mode != "supervised" or action == "MONITOR":
                return ok, why
            pa = self._propose_rule(action, event or {}, ml)
            if pa is None:
                return False, f"supervised mode: no response can be proposed for this {action}, so nothing was done"
            return False, f"{AWAITING} ({pa.id})"

    def _propose_rule(self, action: str, event: dict, ml: bool) -> PendingAction | None:
        """Queue the shipped playbook step that would carry out this rule. None if there is none."""
        from .playbooks import PLAYBOOK_BY_LABEL       # playbooks imports this module
        step_name = RULE_STEP.get(action)
        pb = PLAYBOOK_BY_LABEL.get(event.get("label", ""))
        step = next((s for s in pb.steps if s.action == step_name), None) if pb else None
        if step is None or not event.get("src_ip"):
            return None
        ev = {"flow_id": None, "label": event["label"], "src_ip": event["src_ip"], "dst_ip": event.get("dst_ip"),
              "user": event.get("user"), "confidence": event.get("confidence", 1.0),
              "detector": event.get("detector") or ("ai" if ml else "rule"), "reason": event.get("reason"),
              "origin": "ai_recommendation" if ml else "detection"}
        params = {k: v for k, v in step.params.items() if k != "min_confidence"}
        return self._queue(pb.pb_id, step.action, params, ev)

    def _queue(self, playbook: str, action: str, params: dict, event: dict) -> PendingAction:
        """One pending question per action and target, shared by every process using the store."""
        target = self._target(action, params, event)
        if self.store:              # the data plane and the API are separate processes
            for rec in self.store.hvals("approvals"):
                if rec.get("status") == "pending" and rec.get("action") == action \
                        and self._target(action, rec.get("params", {}), rec.get("event", {})) == target \
                        and time.time() - rec.get("proposed_at", 0) < 3600:
                    self._note_repeat(rec["id"], playbook, event)
                    return PendingAction(**rec)
        for old in list(self.pending.values()):
            if old.status == "pending" and old.action == action \
                    and self._target(action, old.params, old.event) == target \
                    and time.time() - old.proposed_at < 3600:
                current = self._get(old.id)
                if current is not None and current.status == "pending":
                    self._note_repeat(old.id, playbook, event)
                    return old
        if len(self.pending) > 5000:
            self.pending = {k: v for k, v in self.pending.items() if v.status == "pending"}
        pa = PendingAction(id=f"appr-{uuid.uuid4().hex[:8]}", playbook=playbook, action=action, params=params,
                           event=event, proposed_at=time.time())
        self.pending[pa.id] = pa
        if self.store:
            self.store.hset("approvals", pa.id, pa.to_dict(), ttl=86400)
        return pa

    def decide(self, action: str, params: dict, event: dict) -> tuple[str, PendingAction | None]:
        """Returns (disposition, pending?) where disposition is execute | queue | skip."""
        if self.mode == "shadow":       # first, so simulated actions do not use up the rate caps
            self.blocked_by_guardrail.append({"action": action, "target": None, "ts": time.time(),
                                              "reason": "shadow mode: decision recorded, not enforced"})
            return "skip", None
        target = self._target(action, params, event)
        with self.lock:
            if target and action not in HARMLESS and self.trusted(target):
                ok, why = False, f"{target} is a trusted device; refusing automated {action}"
            else:
                ok, why = self.guardrails.check(action, target)
        if not ok:
            self.blocked_by_guardrail.append({"action": action, "target": target, "reason": why, "ts": time.time()})
            return "skip", None
        if (self.mode == "assisted" and action in DESTRUCTIVE) or (not self.ml_allowed(event) and action not in HARMLESS) \
                or (self.mode == "supervised" and action not in HARMLESS):
            with self.lock:
                return "queue", self._queue(event.get("playbook_id", "?"), action, params,
                                            {k: event.get(k) for k in
                                             ("flow_id", "label", "src_ip", "dst_ip", "user", "confidence")})
        return "execute", None

    def ml_allowed(self, event: dict) -> bool:
        """May an AI verdict about this event act without a person? Only if the model is trusted and,
        when a scope is set, the traffic was going to a network inside it."""
        if not self.ml_trusted:
            return False
        if not self.ml_scope:
            return True
        import ipaddress
        try:
            dst = ipaddress.ip_address(str(event.get("dst_ip") or ""))
        except ValueError:
            return False
        return any(dst in n for n in self.ml_scope if n.version == dst.version)

    def _target(self, action: str, params: dict, event: dict) -> str | None:
        src = event.get("src_ip", "")
        if action in ("isolate_internal_host", "rate_limit_internal_host", "revoke_user_sessions"):
            return src if is_internal(src) else event.get("dst_ip")
        if action == "block_external_peer":
            return event.get("dst_ip") if is_internal(src) else src
        if action in ("block_destination",):
            return event.get("dst_ip")
        return event.get("src_ip")

    def _get(self, action_id: str) -> PendingAction | None:
        if self.store:                      # another worker may have decided it already
            rec = self.store.hget("approvals", action_id)
            return PendingAction(**rec) if rec else None
        return self.pending.get(action_id)

    def lookup(self, action_id: str) -> PendingAction | None:
        """None if it does not exist or nobody answered before it expired."""
        pa = self._get(action_id)
        return None if pa is None or (pa.status == "pending" and time.time() - pa.proposed_at > 86400) else pa

    def save(self, pa: PendingAction) -> None:
        self.pending[pa.id] = pa
        if self.store:
            self.store.hset("approvals", pa.id, pa.to_dict(), ttl=86400)

    def _decide_once(self, action_id: str, status: str, approver: str) -> PendingAction | None:
        """Move a *pending* action to a final decision exactly once; otherwise return None."""
        with self.lock:
            pa = self._get(action_id)
            if pa is None or pa.status != "pending":
                return None
            # atomic across workers: only the first caller gets 1
            if self.store and self.store.incr("approval_claims", action_id) != 1:
                return None
            pa.status, pa.approver = status, approver
            self.save(pa)
            return pa

    def approve(self, action_id: str, approver: str) -> PendingAction | None:
        return self._decide_once(action_id, "approved", approver)

    def reject(self, action_id: str, approver: str) -> PendingAction | None:
        return self._decide_once(action_id, "rejected", approver)

    # A pending question absorbs later proposals of the same action on the same target for an hour, so
    # analysts are not flooded. What absorbed it is kept apart from the request itself (so it can never
    # overwrite a decision made meanwhile) and shown with it: how often, when last, and the newest event.
    EVENT_KEYS = ("label", "src_ip", "dst_ip", "dst_port", "proto", "confidence", "rationale", "ts", "flow_id",
                  "source", "detector")

    def _note_repeat(self, action_id: str, playbook: str, event: dict) -> None:
        prev = (self.store.hget("approval_repeats", action_id) if self.store else self.repeats.get(action_id)) or {}
        rec = {"repeats": int(prev.get("repeats", 0)) + 1, "last_seen": time.time(), "latest_playbook": playbook,
               "latest_event": {k: event.get(k) for k in self.EVENT_KEYS if event.get(k) is not None}}
        self.repeats[action_id] = rec
        if self.store:
            self.store.hset("approval_repeats", action_id, rec, ttl=86400)

    def all_approvals(self) -> list[dict]:
        recs = self.store.hvals("approvals") if self.store else [p.to_dict() for p in self.pending.values()]
        reps = {}
        if self.store:
            for r in recs:
                if r.get("status") == "pending":
                    rep = self.store.hget("approval_repeats", r["id"])
                    if rep:
                        reps[r["id"]] = rep
        else:
            reps = self.repeats
        return [{**r, "repeats": 0, "last_seen": None, "latest_event": None, **reps.get(r["id"], {})} for r in recs]

    def list_pending(self) -> list[dict]:
        return [p for p in self.all_approvals() if p.get("status") == "pending"]

    def record_rollback(self, incident: str, rule_ids: list[str], revoked_user: str | None,
                        approval: str | None = None) -> None:
        """``approval``: the approval that made these changes, so undo by its id works whichever event
        (a flow, or a detector's rule) the approval was created from."""
        rec = {"id": uuid.uuid4().hex, "incident": incident, "rule_ids": list(rule_ids), "user": revoked_user,
               "ts": time.time(), "approval": approval}
        self.rollback_log.append(rec)
        if self.store:          # so a response can still be undone after a restart
            self.store.hset("soar_undo", rec["id"], rec, ttl=30 * 86400)

    def rollback(self, incident: str, enforcer) -> dict:
        """Remove the rules that a response made. Says what could not be undone, or never can be."""
        undone, gone, failed, users = 0, 0, {}, set()
        entries = [e for e in (self.store.hvals("soar_undo") if self.store else list(self.rollback_log))
                   if e["incident"] == incident or e.get("approval") == incident]
        for entry in entries:
            if entry["user"]:
                users.add(entry["user"])
            for rid in entry["rule_ids"]:
                try:
                    if enforcer.remove(rid, strict=True):       # only counts once the kernel confirms it
                        undone += 1
                    else:
                        gone += 1
                except Exception as e:
                    failed[rid] = str(e)
        status = ("not_found" if not entries else "failed" if failed and not undone else "partial" if failed
                  else "undone" if undone else "nothing_active")
        return {"incident": incident, "status": status, "rules_removed": undone, "already_gone": gone, "failed": failed,
                "not_undone": [f"ended sessions and grants of {u} (they must sign in or ask again)" for u in sorted(users)]}
