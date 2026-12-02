"""SOAR: automated response playbooks.

A playbook is an ordered list of steps; each step calls an *action* against the firewall
(PEP), the Zero Trust PDP, the ticketing/notification layer or the forensics store. Every
run is timed and returned for the audit trail, so mean-time-to-respond (MTTR) is measured,
not estimated.
"""
from __future__ import annotations

import logging
import threading
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field

from ..firewall.enforcer import Enforcer, Rule
from ..firewall.nft import EnforcementError
from ..netutil import is_internal as _internal
from .safety import HARMLESS

log = logging.getLogger("ngfw.soar")


@dataclass
class Step:
    action: str
    params: dict = field(default_factory=dict)


@dataclass
class Playbook:
    pb_id: str
    name: str
    triggers: list[str]  # detection labels
    min_confidence: float
    severity: str
    steps: list[Step]
    description: str = ""


PLAYBOOKS: list[Playbook] = [
    Playbook("PB-01", "Volumetric attack mitigation", ["DOS", "DDOS"], 0.7, "high", [
        Step("rate_limit_source", {"ttl": 900}),
        Step("block_source", {"ttl": 1800, "min_confidence": 0.9}),
        Step("open_ticket", {"priority": "P2"}),
        Step("notify", {"channel": "soc"}),
    ], "Throttle, then drop, flooding sources; keep the targeted service reachable."),
    Playbook("PB-02", "Reconnaissance containment", ["PORTSCAN"], 0.7, "medium", [
        Step("block_source", {"ttl": 3600}),
        Step("add_watchlist", {}),
        Step("notify", {"channel": "soc"}),
    ], "Scanners are blocked for an hour and watch-listed for correlation."),
    Playbook("PB-03", "Credential attack response", ["BRUTEFORCE"], 0.7, "high", [
        Step("block_source", {"ttl": 7200}),
        Step("force_mfa_target_users", {}),
        Step("open_ticket", {"priority": "P2"}),
        Step("notify", {"channel": "soc"}),
    ], "Stop password spraying/brute force and force step-up auth on targeted accounts."),
    Playbook("PB-04", "Compromised host isolation", ["BOTNET_C2", "MALWARE_DELIVERY", "ANOMALY"], 0.8, "critical", [
        Step("capture_forensics", {}),
        Step("isolate_internal_host", {"ttl": 14400}),
        Step("block_external_peer", {"ttl": 86400}),
        Step("revoke_user_sessions", {}),
        Step("open_ticket", {"priority": "P1"}),
        Step("notify", {"channel": "soc+ir"}),
    ], "Quarantine the internal endpoint, cut the C2/malware infrastructure, revoke identity trust."),
    Playbook("PB-05", "Data exfiltration containment", ["EXFILTRATION"], 0.75, "critical", [
        Step("capture_forensics", {}),
        Step("block_destination", {"ttl": 86400}),
        Step("rate_limit_internal_host", {"ttl": 3600}),
        Step("revoke_user_sessions", {}),
        Step("open_ticket", {"priority": "P1"}),
        Step("notify", {"channel": "soc+dpo"}),
    ], "Stop the outbound channel, throttle the source, revoke the insider's sessions and JIT grants."),
    Playbook("PB-06", "Web application virtual patching", ["WEB_ATTACK"], 0.7, "high", [
        Step("block_source_to_service", {"ttl": 3600}),
        Step("open_ticket", {"priority": "P3"}),
        Step("notify", {"channel": "appsec"}),
    ], "Block the attacker against the targeted service until the application is fixed."),
]
ALLOWED_ACTIONS = frozenset(s.action for p in PLAYBOOKS for s in p.steps)
PLAYBOOK_BY_LABEL = {lbl: pb for pb in PLAYBOOKS for lbl in pb.triggers}


# What a step really did. Only DONE and SIMULATED mean that it ran as intended.
DONE, SIMULATED, NOTHING, SKIPPED = "ok", "simulated", "not_applicable", "skipped"
WAITING, BLOCKED, REJECTED, HELD, FAILED, TIMED_OUT = ("awaiting_approval", "blocked", "rejected", "held", "error",
                                                       "timed_out")
RUN_STATES = {
    "running": "Not finished yet.",
    "completed": "Every step that applied was done.",
    "simulated": "Every step ran, but the firewall is in simulation, so no traffic was affected.",
    "awaiting_approval": "At least one step is waiting for a person. The response is not complete.",
    "held": "At least one step was not allowed (shadow mode, a guardrail, a refusal or the emergency stop). "
            "The response is not complete.",
    "partial": "Some steps worked and at least one failed. The response is not complete.",
    "failed": "At least one step failed, and none worked.",
    "nothing_to_do": "No step applied.",
    "interrupted": "The service stopped during this run. Check what was applied.",
}
KEEP_S = 30 * 86400
MAX_RUN_S = 30.0        # once this has passed, no more steps start. Each firewall change also has its own time limit


def run_status(steps: list[dict]) -> str:
    """The least complete outcome wins, so an incomplete run is never called completed."""
    got = {s["status"] for s in steps}
    unknown = got - {DONE, SIMULATED, NOTHING, SKIPPED, WAITING, BLOCKED, REJECTED, HELD, FAILED, TIMED_OUT}
    if unknown:
        raise ValueError(f"unknown step status: {unknown}")     # never guess that it was a success
    if got & {FAILED, TIMED_OUT}:
        return "partial" if got & {DONE, SIMULATED} else "failed"
    if WAITING in got:
        return "awaiting_approval"
    if got & {BLOCKED, REJECTED, HELD}:
        return "held"
    if SIMULATED in got:
        return "simulated"
    return "completed" if DONE in got else "nothing_to_do"


@dataclass
class PlaybookRun:
    run_id: str
    pb_id: str
    name: str
    severity: str
    trigger: dict
    steps: list[dict]
    started: float
    duration_ms: float
    status: str = "running"

    def to_dict(self) -> dict:
        return asdict(self)


class SOAREngine:
    def __init__(self, enforcer: Enforcer, pdp=None, notifier=None, safety=None, store=None):
        self.fw = enforcer
        self.pdp = pdp
        self.notifier = notifier
        self.safety = safety  # optional SafetyController: guardrails + approvals + shadow mode
        self.store = store
        # Detections and approvals run on different threads. Each must record only its own rules.
        self.lock = threading.RLock()
        self._revoked, self._ticket_number = False, 0
        self._run_rules: list[str] = []         # rules that the current run or approval created
        self.runs: deque[PlaybookRun] = deque(maxlen=500)
        self.tickets: deque[dict] = deque(maxlen=500)
        self.watchlist: set[str] = set()
        self.forensics: deque[dict] = deque(maxlen=200)
        self.recent_flows: deque[dict] = deque(maxlen=5000)  # fed by the pipeline
        if store is not None:
            for rec in sorted(store.hvals("soar_runs"), key=lambda r: r["started"])[-500:]:
                run = PlaybookRun(**rec)
                if run.status == "running":     # it can only be left like this if the service stopped
                    run.status = "interrupted"
                    self._save(run)
                self.runs.appendleft(run)
            self.tickets.extendleft(sorted(store.hvals("soar_tickets"), key=lambda t: t["ts"])[-500:])

    def _save(self, run: PlaybookRun) -> None:
        if self.store is not None:
            self.store.hset("soar_runs", run.run_id, run.to_dict(), ttl=KEEP_S)

    def select(self, label: str, confidence: float) -> Playbook | None:
        pb = PLAYBOOK_BY_LABEL.get(label)
        return pb if pb and confidence >= pb.min_confidence else None

    def run(self, pb: Playbook, event: dict) -> PlaybookRun:
        with self.lock:
            return self._run(pb, event)

    def _run(self, pb: Playbook, event: dict) -> PlaybookRun:
        t0 = time.perf_counter()
        event = {**event, "playbook_id": pb.pb_id}
        self._run_rules, self._revoked = [], False
        run = PlaybookRun(f"run-{uuid.uuid4().hex[:8]}", pb.pb_id, pb.name, pb.severity,
                          {k: event.get(k) for k in ("flow_id", "label", "confidence", "src_ip", "dst_ip", "user")},
                          [], time.time(), 0.0)
        for st in pb.steps:
            s0 = time.perf_counter()
            step = {"action": st.action, "status": SKIPPED, "detail": "confidence below step threshold", "ms": 0.0}
            run.steps.append(step)
            if st.params.get("min_confidence", 0) > event.get("confidence", 1):
                continue
            if s0 - t0 > MAX_RUN_S:
                step.update(status=TIMED_OUT, detail=f"not started: the {MAX_RUN_S:.0f}-second limit for a run had passed")
                continue
            # consult the safety controller: guardrails, approval queue, shadow mode
            if self.safety is not None:
                disp, pa = self.safety.decide(st.action, st.params, event)
                if disp == "skip":
                    reason = (self.safety.blocked_by_guardrail[-1]["reason"]
                              if self.safety.blocked_by_guardrail else f"{self.safety.mode} mode")
                    step.update(status=BLOCKED, detail=reason)
                    continue
                if disp == "queue":
                    step.update(status=WAITING, detail=f"queued for analyst approval ({pa.id})", approval_id=pa.id)
                    continue
            if st.action not in HARMLESS:
                step.update(status="running", detail="")
                self._save(run)         # so a sudden stop in the middle of a change is visible afterwards
            status, detail = self._attempt(st.action, event, pb, st.params)
            step.update(status=status, detail=detail, ms=round((time.perf_counter() - s0) * 1000, 3))
        if self.safety is not None:
            self._record_undo(event, event.get("flow_id") or run.run_id)
        run.status = run_status(run.steps)
        run.duration_ms = round((time.perf_counter() - t0) * 1000, 3)
        if any(s["action"] not in HARMLESS and s["status"] not in (BLOCKED, SKIPPED) for s in run.steps):
            self._save(run)             # runs that only suggested something stay in memory
        self.runs.appendleft(run)
        return run

    # ------------------------------------------------------------------ actions
    def _attempt(self, action: str, event: dict, pb, params: dict) -> tuple[str, str]:
        """Run a step. If it fails partway through, undo what that step had already created."""
        before = len(self._run_rules)
        try:
            return self.execute(action, event, pb, params)
        except EnforcementError as e:       # the rule is still wanted, and housekeeping keeps trying
            return FAILED, f"{e}. It will be retried automatically"
        except Exception as e:              # a failing step must not stop the rest of the response
            made, kept = self._run_rules[before:], []
            for rid in made:
                try:
                    self.fw.remove(rid, strict=True)
                except Exception:
                    log.exception("rule %s from a failed step could not be undone", rid)
                    kept.append(rid)
            del self._run_rules[before:]
            self._run_rules += kept         # so that a later undo can try again
            note = (f". {len(made) - len(kept)} rule(s) that this step had made were undone" if made else "") + \
                   (f". STILL ACTIVE: {', '.join(kept)}" if kept else "")
            return FAILED, f"{e or type(e).__name__}{note}"

    def execute(self, action: str, event: dict, pb, params: dict) -> tuple[str, str]:
        """Run one playbook action. Only actions named in a shipped playbook can ever run."""
        if action not in ALLOWED_ACTIONS:
            raise ValueError(f"unknown action {action!r}")
        return getattr(self, f"_a_{action}")(event, pb, **{k: v for k, v in params.items()
                                                           if k != "min_confidence"})

    def _record_undo(self, event: dict, incident: str, approval: str | None = None) -> None:
        if self._run_rules or self._revoked:
            self.safety.record_rollback(incident, self._run_rules, event.get("user") if self._revoked else None,
                                        approval=approval)

    def execute_approved(self, pa) -> None:
        """Run an approved action once, recording its real outcome and how to undo it."""
        pb = next((p for p in PLAYBOOKS if p.pb_id == pa.playbook), None)
        with self.lock:
            self._run_rules, self._revoked = [], False
            if pb is None:
                status, detail = FAILED, f"unknown playbook {pa.playbook!r}"
            else:
                status, detail = self._attempt(pa.action, pa.event, pb, pa.params)
            pa.result, pa.outcome = detail, status
            pa.status = "executed" if status in (DONE, SIMULATED, NOTHING) else "failed"
            # filed under the flow and the approval, so an undo by either finds it
            self._record_undo(pa.event, pa.event.get("flow_id") or pa.id, approval=pa.id)
            self.safety.save(pa)
            self.resolve(pa.id, status, f"approved by {pa.approver}: {detail}")

    def resolve(self, approval_id: str, status: str, detail: str) -> None:
        """Update every run that was waiting for this approval. (Repeated events share one.)"""
        with self.lock:
            for run in self.runs:
                for step in run.steps:
                    if step.get("approval_id") == approval_id and step["status"] == WAITING:
                        step.update(status=status, detail=detail)
                        run.status = run_status(run.steps)
                        self._save(run)

    def close_expired(self) -> None:
        """An approval that nobody answered has expired, so its runs are no longer waiting."""
        if self.safety is None:
            return
        waiting = {s["approval_id"] for r in list(self.runs) for s in r.steps
                   if s["status"] == WAITING and s.get("approval_id")}
        for approval_id in waiting:
            pa = self.safety.lookup(approval_id)
            if pa is None:
                self.resolve(approval_id, HELD, "nobody answered, so the request expired and nothing was done")
            elif pa.status == "rejected":       # perhaps decided by another process
                self.resolve(approval_id, REJECTED, f"refused by {pa.approver}")
            elif pa.status in ("executed", "failed"):
                self.resolve(approval_id, pa.outcome or (DONE if pa.status == "executed" else FAILED), str(pa.result))

    def _rule(self, action, pb, reason, ttl, **m) -> tuple[str, str]:
        wanted = Rule(action=action, reason=reason, source=f"soar:{pb.pb_id}", ttl_seconds=ttl, **m)
        r = self.fw.add(wanted)
        new = r.rule_id == wanted.rule_id
        if new:         # add() renews a matching rule. Undo must never delete one that was already there
            self._run_rules.append(r.rule_id)
        state = self.fw.enforcement(r.rule_id)
        if state == "failed":       # housekeeping retries it, but it is not a successful block
            raise EnforcementError(f"{r.action} rule {r.rule_id} is not in the kernel: {self.fw.kernel_error}")
        detail = f"{r.action} rule {r.rule_id} ({state})" + ("" if new else ", which already existed")
        return {"enforced": DONE, "simulated": SIMULATED}.get(state, HELD), detail

    def _a_block_source(self, ev, pb, ttl=3600):
        return self._rule("BLOCK", pb, f"{ev['label']} source", ttl, src_ip=ev["src_ip"])

    def _a_rate_limit_source(self, ev, pb, ttl=900):
        return self._rule("RATE_LIMIT", pb, f"{ev['label']} source", ttl, src_ip=ev["src_ip"])

    def _a_block_source_to_service(self, ev, pb, ttl=3600):
        return self._rule("BLOCK", pb, "web attack", ttl, src_ip=ev["src_ip"], dst_ip=ev["dst_ip"])

    def _a_block_destination(self, ev, pb, ttl=86400):
        return self._rule("BLOCK", pb, "exfiltration destination", ttl, dst_ip=ev["dst_ip"])

    def _a_rate_limit_internal_host(self, ev, pb, ttl=3600):
        return self._rule("RATE_LIMIT", pb, "exfiltration source", ttl, src_ip=ev["src_ip"])

    def _a_isolate_internal_host(self, ev, pb, ttl=14400):
        host = ev["src_ip"] if _internal(ev["src_ip"]) else ev["dst_ip"]
        if not _internal(host):
            return NOTHING, "no internal host to isolate"
        return self._rule("ISOLATE", pb, f"{ev['label']} compromised host", ttl, src_ip=host)

    def _a_block_external_peer(self, ev, pb, ttl=86400):
        peer = ev["dst_ip"] if _internal(ev["src_ip"]) else ev["src_ip"]
        if _internal(peer):
            return NOTHING, "peer is internal"
        out = [self._rule("BLOCK", pb, f"{ev['label']} infrastructure", ttl, **{side: peer})
               for side in ("dst_ip", "src_ip")]
        worst = next((s for s in (HELD, SIMULATED) if s in [o[0] for o in out]), DONE)
        return worst, "; ".join(o[1] for o in out)

    def _a_revoke_user_sessions(self, ev, pb):
        user = ev.get("user")
        if not user or user == "-" or self.pdp is None:
            return NOTHING, "no identity bound to flow"
        sids = self.pdp.revoke_user(user, f"{pb.pb_id} {ev['label']}")
        self.pdp.ueba.profile(user).threat = max(self.pdp.ueba.profile(user).threat, 0.95)
        self._revoked = True
        return DONE, f"revoked {len(sids)} session(s) and JIT grants of {user}"

    def _a_force_mfa_target_users(self, ev, pb):
        if self.pdp is None:
            return NOTHING, "Zero Trust access is not in use"
        self.pdp.load()
        n = 0
        for sid, s in list(self.pdp.sessions.items()):
            if s["resource"] and self.pdp.policy["resources"][s["resource"]]["ip"] == ev["dst_ip"]:
                self.pdp.end_session(sid)
                n += 1
        if not n:
            return NOTHING, "no Zero Trust access sessions to this target"
        return DONE, f"ended {n} access session(s) to this target, so access must be requested again"

    def _a_add_watchlist(self, ev, pb):
        if len(self.watchlist) >= 10_000:
            self.watchlist.pop()
        self.watchlist.add(ev["src_ip"])
        return DONE, f"{ev['src_ip']} added to watchlist ({len(self.watchlist)} entries)"

    def _a_capture_forensics(self, ev, pb):
        host = ev["src_ip"] if _internal(ev["src_ip"]) else ev["dst_ip"]
        related = [f for f in self.recent_flows if host in (f.get("src_ip"), f.get("dst_ip"))][-200:]
        self.forensics.appendleft({"id": f"fx-{uuid.uuid4().hex[:6]}", "host": host, "ts": time.time(),
                                   "flows": related, "trigger": ev.get("flow_id")})
        return DONE, f"snapshot of {len(related)} related flows for {host}"

    def _a_open_ticket(self, ev, pb, priority="P3"):
        for old in self.tickets:        # repeated detections add to one ticket
            if (old["src_ip"], old["dst_ip"], old["title"]) == (ev["src_ip"], ev["dst_ip"], f"{pb.name}: {ev['label']}") \
                    and time.time() - old["ts"] < 3600:
                old["events"] = old.get("events", 1) + 1
                return DONE, f"added to {old['ticket']}"
        self._ticket_number += 1        # from the store if there is one, so numbers never repeat
        number = self.store.incr("soar_counters", "tickets") if self.store is not None else self._ticket_number
        t = {"ticket": f"INC-{1000 + number}", "priority": priority, "title": f"{pb.name}: {ev['label']}",
             "src_ip": ev["src_ip"], "dst_ip": ev["dst_ip"], "user": ev.get("user"), "ts": time.time(),
             "rationale": ev.get("rationale"), "events": 1}
        self.tickets.appendleft(t)
        if self.store is not None:
            self.store.hset("soar_tickets", t["ticket"], t, ttl=KEEP_S)
        return DONE, f"{t['ticket']}, kept in CogniSecure (no external ticket system is connected)"

    def _a_notify(self, ev, pb, channel="soc"):
        where = list(getattr(self.notifier, "enabled", ()))
        if not where:
            return NOTHING, "no SIEM or webhook is set up, so nobody was notified"
        errors = self.notifier.errors
        self.notifier.send({"type": "soar", "playbook": pb.pb_id, "severity": pb.severity, "channel": channel, **{
            k: ev.get(k) for k in ("label", "src_ip", "dst_ip", "user", "confidence", "rationale")}})
        if self.notifier.errors > errors and self.notifier.q.full():
            return FAILED, "the notification queue is full, so this one was dropped"
        return DONE, f"queued for {', '.join(where)} ({channel}). Delivery happens later and is not confirmed here"
