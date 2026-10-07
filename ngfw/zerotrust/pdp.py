"""Zero Trust Policy Decision Point (PDP) - NIST SP 800-207 logical component.

Every access request is evaluated on every call ("never trust, always verify"):

  1. identity & role entitlement (RBAC)       -> who may touch the resource at all
  2. action scope (Just-Enough-Access, JEA)    -> which verbs the role may use
  3. Just-In-Time grant for jit_only resources -> standing privilege is zero
  4. device posture                            -> unmanaged / non-compliant devices
  5. micro-segmentation                        -> is the network path allowed
  6. real-time UEBA risk vs sensitivity        -> ALLOW / STEP_UP (MFA) / DENY

Sessions are re-evaluated continuously; if a user's risk rises mid-session the session is
revoked and the Policy Enforcement Point (the firewall) is told to cut it.
"""
from __future__ import annotations

import ipaddress
import time
import uuid
from dataclasses import asdict, dataclass, field

import yaml

from .ueba import UEBA

SENS_ORDER = ["low", "medium", "high", "critical"]


@dataclass
class AccessRequest:
    user: str
    role: str
    device: str
    resource: str
    action: str = "read"
    mfa_passed: bool = False
    src_ip: str | None = None


@dataclass
class AccessDecision:
    decision: str  # ALLOW | STEP_UP | DENY
    resource: str
    user: str
    risk: float
    reasons: list[str]
    session_id: str | None = None
    ttl_seconds: int | None = None
    obligations: list[str] = field(default_factory=list)
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class JITGrant:
    grant_id: str
    user: str
    resource: str
    actions: list[str]
    justification: str
    expires_at: float
    status: str  # APPROVED | PENDING | REVOKED | EXPIRED
    approver: str | None = None

    def active(self, now: float | None = None) -> bool:
        return self.status == "APPROVED" and (now or time.time()) < self.expires_at


class PolicyDecisionPoint:
    def __init__(self, policy_path: str, ueba: UEBA | None = None):
        with open(policy_path) as f:
            self.policy = yaml.safe_load(f)
        self.ueba = ueba or UEBA()
        self.segments = {k: ipaddress.ip_network(v) for k, v in self.policy["segments"].items()}
        self.grants: dict[str, JITGrant] = {}
        self.sessions: dict[str, dict] = {}
        self.decisions: list[AccessDecision] = []

    # ------------------------------------------------------------- micro-segmentation
    def segment_of(self, ip: str) -> str:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return "internet"
        for name, net in self.segments.items():
            if a in net:
                return name
        return "internet"

    def path_allowed(self, src_ip: str, dst_ip: str, port: int) -> tuple[bool, str]:
        s, d = self.segment_of(src_ip), self.segment_of(dst_ip)
        if s == d and s != "internet":
            return True, f"intra-segment {s}"
        if s == "internet" and d == "internet":
            return True, "transit"
        rules = (self.policy["segment_matrix"].get(s) or {}).get(d)
        if rules is None:
            return False, f"{s} -> {d} not permitted by segmentation policy"
        if "*" in rules or int(port) in rules:
            return True, f"{s} -> {d}:{port} permitted"
        return False, f"{s} -> {d}:{port} port not permitted"

    # ------------------------------------------------------------- JIT / JEA
    def request_jit(self, user: str, role: str, resource: str, actions: list[str], justification: str,
                    minutes: int | None = None) -> JITGrant:
        cfg = self.policy["jit"]
        res = self.policy["resources"][resource]
        minutes = min(minutes or cfg["default_minutes"], cfg["max_minutes"])
        eligible = role in res["roles"] and set(actions) <= set(res["actions"])
        risk = self.ueba.risk(user)
        status = "APPROVED" if eligible and risk <= cfg["auto_approve_max_risk"] else ("PENDING" if eligible else "REVOKED")
        g = JITGrant(grant_id=f"jit-{uuid.uuid4().hex[:8]}", user=user, resource=resource, actions=actions,
                     justification=justification, expires_at=time.time() + minutes * 60, status=status,
                     approver="auto (low risk)" if status == "APPROVED" else None)
        self.grants[g.grant_id] = g
        return g

    def approve_jit(self, grant_id: str, approver: str) -> JITGrant:
        g = self.grants[grant_id]
        if g.status == "PENDING":
            g.status, g.approver = "APPROVED", approver
        return g

    def revoke_jit(self, grant_id: str) -> JITGrant:
        g = self.grants[grant_id]
        g.status = "REVOKED"
        return g

    def _active_grant(self, user: str, resource: str, action: str) -> JITGrant | None:
        now = time.time()
        for g in self.grants.values():
            if g.status == "APPROVED" and now >= g.expires_at:
                g.status = "EXPIRED"
            if g.user == user and g.resource == resource and action in g.actions and g.active(now):
                return g
        return None

    # ------------------------------------------------------------- decision
    def evaluate(self, req: AccessRequest) -> AccessDecision:
        res = self.policy["resources"].get(req.resource)
        reasons: list[str] = []
        risk = self.ueba.risk(req.user)

        def done(decision: str, **kw) -> AccessDecision:
            d = AccessDecision(decision=decision, resource=req.resource, user=req.user, risk=risk, reasons=reasons, **kw)
            self.decisions.append(d)
            self.decisions = self.decisions[-1000:]
            return d

        if res is None:
            reasons.append("unknown resource (default deny)")
            return done("DENY")
        sens = res["sensitivity"]
        # 1. RBAC entitlement
        role_cfg = self.policy["roles"].get(req.role)
        if role_cfg is None or req.role not in res["roles"]:
            reasons.append(f"role '{req.role}' not entitled to {req.resource}")
            return done("DENY")
        # 2. JEA action scope
        if req.action not in res["actions"]:
            reasons.append(f"action '{req.action}' outside least-privilege scope {res['actions']}")
            return done("DENY")
        # 3. JIT: time-boxed elevation is the *only* way to reach jit_only resources
        grant = None
        if res.get("jit_only"):
            grant = self._active_grant(req.user, req.resource, req.action)
            if grant is None:
                reasons.append("no active Just-In-Time grant (zero standing privilege)")
                return done("DENY", obligations=["request_jit"])
            reasons.append(f"JIT grant {grant.grant_id} valid for {int(grant.expires_at - time.time())}s")
        elif SENS_ORDER.index(sens) > SENS_ORDER.index(role_cfg["max_sensitivity"]):
            reasons.append(f"role clearance {role_cfg['max_sensitivity']} < resource sensitivity {sens}")
            return done("DENY")
        # 4. device posture
        posture = self.ueba.device_posture.get(req.device, {"compliant": True})
        if not posture.get("compliant", True):
            reasons.append(f"device {req.device} non-compliant ({posture.get('issue', 'posture check failed')})")
            if SENS_ORDER.index(sens) >= 2:
                return done("DENY", obligations=["remediate_device"])
        # 5. network path
        if req.src_ip:
            ok, why = self.path_allowed(req.src_ip, res["ip"], res["port"])
            reasons.append(why)
            if not ok:
                return done("DENY")
        # 6. risk-adaptive
        th = self.policy["risk_thresholds"][sens]
        reasons.append(f"user risk {risk:.0f} vs {sens} thresholds (step-up {th['step_up']}, deny {th['deny']})")
        if risk >= th["deny"]:
            return done("DENY", obligations=["notify_soc"])
        needs_mfa = res.get("require_mfa") or risk >= th["step_up"]
        if needs_mfa and not req.mfa_passed:
            reasons.append("step-up authentication required")
            return done("STEP_UP", obligations=["mfa"])
        ttl = int(min(grant.expires_at - time.time(), 3600) if grant else {"low": 3600, "medium": 1800,
                                                                             "high": 900, "critical": 600}[sens])
        sid = f"s-{uuid.uuid4().hex[:10]}"
        self.sessions[sid] = {"user": req.user, "role": req.role, "device": req.device, "resource": req.resource,
                              "action": req.action, "sensitivity": sens, "started": time.time(),
                              "expires": time.time() + ttl, "src_ip": req.src_ip}
        return done("ALLOW", session_id=sid, ttl_seconds=ttl,
                    obligations=["continuous_verification", f"reauth_in_{ttl}s"])

    def reevaluate_sessions(self) -> list[dict]:
        """Continuous verification: revoke sessions whose risk crossed the deny threshold."""
        revoked, now = [], time.time()
        for sid, s in list(self.sessions.items()):
            th = self.policy["risk_thresholds"][s["sensitivity"]]
            risk = self.ueba.risk(s["user"])
            reason = None
            if now > s["expires"]:
                reason = "session expired"
            elif risk >= th["deny"]:
                reason = f"risk rose to {risk:.0f}"
            if reason:
                revoked.append({"session_id": sid, **s, "reason": reason})
                del self.sessions[sid]
        return revoked

    def revoke_user(self, user: str, reason: str) -> list[str]:
        out = [sid for sid, s in self.sessions.items() if s["user"] == user]
        for sid in out:
            del self.sessions[sid]
        for g in self.grants.values():
            if g.user == user and g.status in ("APPROVED", "PENDING"):
                g.status = "REVOKED"
        return out
