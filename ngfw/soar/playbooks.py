"""SOAR: automated response playbooks.

A playbook is an ordered list of steps; each step calls an *action* against the firewall
(PEP), the Zero Trust PDP, the ticketing/notification layer or the forensics store. Every
run is timed and returned for the audit trail, so mean-time-to-respond (MTTR) is measured,
not estimated.
"""
from __future__ import annotations

import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field

from ..firewall.enforcer import Enforcer, Rule
from ..firewall.nft import EnforcementError
from ..netutil import is_internal as _internal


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

    def to_dict(self) -> dict:
        return asdict(self)


class SOAREngine:
    def __init__(self, enforcer: Enforcer, pdp=None, notifier=None, safety=None):
        self.fw = enforcer
        self.pdp = pdp
        self.notifier = notifier
        self.safety = safety  # optional SafetyController: guardrails + approvals + shadow mode
        self.runs: deque[PlaybookRun] = deque(maxlen=500)
        self.tickets: deque[dict] = deque(maxlen=500)
        self.watchlist: set[str] = set()
        self.forensics: deque[dict] = deque(maxlen=200)
        self.recent_flows: deque[dict] = deque(maxlen=5000)  # fed by the pipeline

    def select(self, label: str, confidence: float) -> Playbook | None:
        pb = PLAYBOOK_BY_LABEL.get(label)
        return pb if pb and confidence >= pb.min_confidence else None

    def run(self, pb: Playbook, event: dict) -> PlaybookRun:
        t0 = time.perf_counter()
        steps = []
        event = {**event, "playbook_id": pb.pb_id}
        self._run_rules: list[str] = []  # rules created this run, for rollback
        for st in pb.steps:
            s0 = time.perf_counter()
            if st.params.get("min_confidence", 0) > event.get("confidence", 1):
                steps.append({"action": st.action, "status": "skipped", "detail": "confidence below step threshold",
                              "ms": 0.0})
                continue
            # consult the safety controller: guardrails, approval queue, shadow mode
            if self.safety is not None:
                disp, pa = self.safety.decide(st.action, st.params, event)
                if disp == "skip":
                    reason = (self.safety.blocked_by_guardrail[-1]["reason"]
                              if self.safety.blocked_by_guardrail else f"{self.safety.mode} mode")
                    steps.append({"action": st.action, "status": "blocked", "detail": reason, "ms": 0.0})
                    continue
                if disp == "queue":
                    steps.append({"action": st.action, "status": "awaiting_approval",
                                  "detail": f"queued for analyst approval ({pa.id})", "ms": 0.0})
                    continue
            try:
                detail = self.execute(st.action, event, pb, st.params)
                status = "ok"
            except Exception as e:  # a failing step must not stop containment
                detail, status = str(e), "error"
            steps.append({"action": st.action, "status": status, "detail": detail,
                          "ms": round((time.perf_counter() - s0) * 1000, 3)})
        if self.safety is not None and self._run_rules:
            self.safety.record_rollback(event.get("flow_id", "?"), self._run_rules, event.get("user"))
        run = PlaybookRun(f"run-{uuid.uuid4().hex[:8]}", pb.pb_id, pb.name, pb.severity,
                          {k: event.get(k) for k in ("flow_id", "label", "confidence", "src_ip", "dst_ip", "user")},
                          steps, time.time(), round((time.perf_counter() - t0) * 1000, 3))
        self.runs.appendleft(run)
        return run

    # ------------------------------------------------------------------ actions
    def execute(self, action: str, event: dict, pb, params: dict) -> str:
        """Run one playbook action. Only actions named in a shipped playbook can ever run."""
        if action not in ALLOWED_ACTIONS:
            raise ValueError(f"unknown action {action!r}")
        return getattr(self, f"_a_{action}")(event, pb, **{k: v for k, v in params.items()
                                                           if k != "min_confidence"})

    def execute_approved(self, pa) -> None:
        """Run an approved action once, recording its real outcome and how to undo it."""
        pb = next((p for p in PLAYBOOKS if p.pb_id == pa.playbook), None)
        self._run_rules = []
        try:
            if pb is None:
                raise ValueError(f"unknown playbook {pa.playbook!r}")
            pa.result = self.execute(pa.action, pa.event, pb, pa.params)
            pa.status = "executed"
        except Exception as e:
            pa.status, pa.result = "failed", str(e)
        if self._run_rules:
            self.safety.record_rollback(pa.event.get("flow_id") or pa.id, self._run_rules, pa.event.get("user"))
        self.safety.save(pa)

    def _rule(self, action, pb, reason, ttl, **m) -> str:
        r = self.fw.add(Rule(action=action, reason=reason, source=f"soar:{pb.pb_id}", ttl_seconds=ttl, **m))
        if hasattr(self, "_run_rules"):
            self._run_rules.append(r.rule_id)
        state = self.fw.enforcement(r.rule_id)
        if state == "failed":       # housekeeping retries it, but it is not a successful block
            raise EnforcementError(f"{r.action} rule {r.rule_id} is not in the kernel: {self.fw.kernel_error}")
        return f"{r.action} rule {r.rule_id} ({state})"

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
            return "no internal host to isolate"
        return self._rule("ISOLATE", pb, f"{ev['label']} compromised host", ttl, src_ip=host)

    def _a_block_external_peer(self, ev, pb, ttl=86400):
        peer = ev["dst_ip"] if _internal(ev["src_ip"]) else ev["src_ip"]
        if _internal(peer):
            return "peer is internal"
        return self._rule("BLOCK", pb, f"{ev['label']} infrastructure", ttl, dst_ip=peer) + "; " + \
            self._rule("BLOCK", pb, f"{ev['label']} infrastructure", ttl, src_ip=peer)

    def _a_revoke_user_sessions(self, ev, pb):
        user = ev.get("user")
        if not user or user == "-" or self.pdp is None:
            return "no identity bound to flow"
        sids = self.pdp.revoke_user(user, f"{pb.pb_id} {ev['label']}")
        self.pdp.ueba.profile(user).threat = max(self.pdp.ueba.profile(user).threat, 0.95)
        return f"revoked {len(sids)} session(s) and JIT grants of {user}"

    def _a_force_mfa_target_users(self, ev, pb):
        if self.pdp is None:
            return "pdp unavailable"
        n = 0
        for sid, s in list(self.pdp.sessions.items()):
            if s["resource"] and self.pdp.policy["resources"][s["resource"]]["ip"] == ev["dst_ip"]:
                del self.pdp.sessions[sid]
                n += 1
        return f"{n} session(s) on target forced to re-authenticate with MFA"

    def _a_add_watchlist(self, ev, pb):
        self.watchlist.add(ev["src_ip"])
        return f"{ev['src_ip']} added to watchlist ({len(self.watchlist)} entries)"

    def _a_capture_forensics(self, ev, pb):
        host = ev["src_ip"] if _internal(ev["src_ip"]) else ev["dst_ip"]
        related = [f for f in self.recent_flows if host in (f.get("src_ip"), f.get("dst_ip"))][-200:]
        self.forensics.appendleft({"id": f"fx-{uuid.uuid4().hex[:6]}", "host": host, "ts": time.time(),
                                   "flows": related, "trigger": ev.get("flow_id")})
        return f"snapshot of {len(related)} related flows for {host}"

    def _a_open_ticket(self, ev, pb, priority="P3"):
        t = {"ticket": f"INC-{len(self.tickets) + 1001}", "priority": priority, "title": f"{pb.name}: {ev['label']}",
             "src_ip": ev["src_ip"], "dst_ip": ev["dst_ip"], "user": ev.get("user"), "ts": time.time(),
             "rationale": ev.get("rationale")}
        self.tickets.appendleft(t)
        return t["ticket"]

    def _a_notify(self, ev, pb, channel="soc"):
        if self.notifier:
            self.notifier.send({"type": "soar", "playbook": pb.pb_id, "severity": pb.severity, "channel": channel, **{
                k: ev.get(k) for k in ("label", "src_ip", "dst_ip", "user", "confidence", "rationale")}})
        return f"notified {channel}"
