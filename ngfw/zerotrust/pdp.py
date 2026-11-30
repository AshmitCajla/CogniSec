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
import os
import threading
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
    requested_by: str | None = None

    def active(self, now: float | None = None) -> bool:
        return self.status == "APPROVED" and (now or time.time()) < self.expires_at


class PolicyError(ValueError):
    """An access request refers to something that does not exist or is not allowed."""


class PolicyDecisionPoint:
    """``strict`` (always on when the API requires authentication) means:

    * a subject's role comes from the identity directory, not from the request;
    * subjects that are unknown or disabled are denied;
    * a device with no posture record, or one older than ``NGFW_POSTURE_MAX_AGE`` seconds (24
      hours by default), counts as non-compliant. This is also checked during sessions.

    ``mfa_passed`` is the calling integration's statement, and is trusted as much as that
    integration's credential. CogniSecure cannot check MFA itself without an identity provider.

    Grants, sessions, identities and posture live in ``store`` when one is given, so they survive
    restarts and every worker sees the same state.
    """

    def __init__(self, policy_path: str, ueba: UEBA | None = None, store=None, strict: bool = False):
        self.store = store
        self.strict = strict
        self.posture_max_age = float(os.getenv("NGFW_POSTURE_MAX_AGE", "86400"))
        if not 60 <= self.posture_max_age <= 366 * 86400:
            raise PolicyError("NGFW_POSTURE_MAX_AGE must be from 60 seconds to 366 days")
        self.identities: dict[str, dict] = {}
        self.lock = threading.RLock()
        with open(policy_path) as f:
            self.policy = yaml.safe_load(f)
        self.ueba = ueba or UEBA()
        self.segments = {k: ipaddress.ip_network(v) for k, v in self.policy["segments"].items()}
        self.grants: dict[str, JITGrant] = {}
        self.sessions: dict[str, dict] = {}
        self.decisions: list[AccessDecision] = []
        self.load()

    # ------------------------------------------------------------- shared state
    def load(self) -> None:
        """Refresh from the store. Errors propagate: deciding on stale trust is not safe."""
        if self.store is None:
            return
        with self.lock:
            grants = {d["grant_id"]: JITGrant(**d) for d in self.store.hvals("zt_grants")}
            sessions = {d["session_id"]: {k: v for k, v in d.items() if k != "session_id"}
                        for d in self.store.hvals("zt_sessions")}
            identities = {d["user"]: d for d in self.store.hvals("zt_identities")}
            posture = {d["device"]: d for d in self.store.hvals("zt_posture")}
            self.grants, self.sessions, self.identities = grants, sessions, identities
            self.ueba.device_posture = posture

    def _save_grant(self, g: JITGrant) -> None:
        self.grants[g.grant_id] = g
        if self.store is not None:      # kept for a day after expiry, for review
            self.store.hset("zt_grants", g.grant_id, asdict(g), ttl=max(1, int(g.expires_at - time.time())) + 86400)

    def end_session(self, sid: str) -> bool:
        found = self.sessions.pop(sid, None) is not None
        if self.store is not None:
            found = self.store.hdel("zt_sessions", sid) or found
        return found

    def set_identity(self, user: str, role: str, enabled: bool = True) -> dict:
        """Add or change a subject. Changing it ends their sessions and grants."""
        if role not in self.policy["roles"]:
            raise PolicyError(f"role must be one of {', '.join(self.policy['roles'])}")
        rec = {"user": user, "role": role, "enabled": bool(enabled)}
        with self.lock:
            self.load()
            changed = user in self.identities and self.identities[user] != rec
            self.identities[user] = rec
            if self.store is not None:
                self.store.hset("zt_identities", user, rec)
            if changed:
                self.revoke_user(user, "identity changed")
        return rec

    def remove_identity(self, user: str) -> bool:
        with self.lock:
            self.load()
            found = self.identities.pop(user, None) is not None
            if self.store is not None:
                self.store.hdel("zt_identities", user)
            self.revoke_user(user, "identity removed")
        return found

    def set_posture(self, device: str, compliant: bool, issue: str | None = None, source: str = "webhook") -> list[str]:
        """Record posture. A device that becomes non-compliant loses its sensitive sessions."""
        rec = {"device": device, "compliant": bool(compliant), "issue": issue, "source": source, "ts": time.time()}
        with self.lock:
            self.load()
            self.ueba.device_posture[device] = rec
            if self.store is not None:
                self.store.hset("zt_posture", device, rec)
            if compliant:
                return []
            ended = [sid for sid, s in self.sessions.items()
                     if s["device"] == device and SENS_ORDER.index(s["sensitivity"]) >= 2]
            for sid in ended:
                self.end_session(sid)
            return ended

    def _posture(self, device: str) -> dict:
        rec = self.ueba.device_posture.get(device)
        if not self.strict:
            return rec or {"compliant": True}
        if rec is None:
            return {"compliant": False, "issue": "no posture record"}
        if rec.get("compliant") and time.time() - rec.get("ts", 0) > self.posture_max_age:
            return {"compliant": False, "issue": "posture record is out of date"}
        return rec

    def _role(self, user: str, claimed: str) -> str | None:
        if not self.strict:
            return claimed
        rec = self.identities.get(user)
        return rec["role"] if rec and rec.get("enabled", True) else None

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
                    minutes: int | None = None, requested_by: str | None = None) -> JITGrant:
        self.load()
        cfg = self.policy["jit"]
        res = self.policy["resources"].get(resource)
        if res is None:
            raise PolicyError("unknown resource")
        if not actions:
            raise PolicyError("request at least one action")
        minutes = max(1, min(minutes or cfg["default_minutes"], cfg["max_minutes"]))
        role = self._role(user, role)
        eligible = role is not None and role in res["roles"] and set(actions) <= set(res["actions"])
        risk = self.ueba.risk(user)
        status = "APPROVED" if eligible and risk <= cfg["auto_approve_max_risk"] else ("PENDING" if eligible else "REVOKED")
        g = JITGrant(grant_id=f"jit-{uuid.uuid4().hex[:8]}", user=user, resource=resource, actions=actions,
                     justification=justification, expires_at=time.time() + minutes * 60, status=status,
                     approver="auto (low risk)" if status == "APPROVED" else None, requested_by=requested_by)
        self._save_grant(g)
        return g

    def approve_jit(self, grant_id: str, approver: str) -> JITGrant:
        with self.lock:
            self.load()
            g = self.grants.get(grant_id)
            if g is None:
                raise PolicyError("no such grant")
            if g.status != "PENDING" or time.time() >= g.expires_at:
                raise PolicyError("this grant is no longer pending")
            if approver in (g.user, g.requested_by):
                raise PolicyError("you cannot approve your own request")
            g.status, g.approver = "APPROVED", approver
            self._save_grant(g)
            return g

    def revoke_jit(self, grant_id: str) -> JITGrant:
        with self.lock:
            self.load()
            g = self.grants.get(grant_id)
            if g is None:
                raise PolicyError("no such grant")
            g.status = "REVOKED"
            self._save_grant(g)
            # access that only existed because of this grant ends with it
            for sid, s in list(self.sessions.items()):
                if s.get("grant_id") == grant_id:
                    self.end_session(sid)
            return g

    def _active_grant(self, user: str, resource: str, action: str) -> JITGrant | None:
        now = time.time()
        for g in list(self.grants.values()):
            if g.status == "APPROVED" and now >= g.expires_at:
                g.status = "EXPIRED"
                self._save_grant(g)
            if g.user == user and g.resource == resource and action in g.actions and g.active(now):
                return g
        return None

    # ------------------------------------------------------------- decision
    def evaluate(self, req: AccessRequest) -> AccessDecision:
        with self.lock:
            self.load()
            return self._evaluate(req)

    def _evaluate(self, req: AccessRequest) -> AccessDecision:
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
        role = self._role(req.user, req.role)
        if role is None:
            reasons.append("identity is unknown or disabled (default deny)")
            return done("DENY")
        role_cfg = self.policy["roles"].get(role)
        if role_cfg is None or role not in res["roles"]:
            reasons.append(f"role '{role}' not entitled to {req.resource}")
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
        posture = self._posture(req.device)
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
        self.sessions[sid] = {"user": req.user, "role": role, "device": req.device, "resource": req.resource,
                              "action": req.action, "sensitivity": sens, "started": time.time(),
                              "expires": time.time() + ttl, "src_ip": req.src_ip,
                              "grant_id": grant.grant_id if grant else None}
        if self.store is not None:
            self.store.hset("zt_sessions", sid, {"session_id": sid, **self.sessions[sid]}, ttl=ttl + 60)
        return done("ALLOW", session_id=sid, ttl_seconds=ttl,
                    obligations=["continuous_verification", f"reauth_in_{ttl}s"])

    def reevaluate_sessions(self) -> list[dict]:
        """Continuous verification: revoke sessions whose risk crossed the deny threshold."""
        self.load()
        revoked, now = [], time.time()
        for sid, s in list(self.sessions.items()):
            th = self.policy["risk_thresholds"][s["sensitivity"]]
            risk = self.ueba.risk(s["user"])
            reason = None
            if now > s["expires"]:
                reason = "session expired"
            elif risk >= th["deny"]:
                reason = f"risk rose to {risk:.0f}"
            elif SENS_ORDER.index(s["sensitivity"]) >= 2 and not self._posture(s["device"]).get("compliant", True):
                reason = f"device is no longer compliant ({self._posture(s['device']).get('issue') or 'failed'})"
            if reason:
                revoked.append({"session_id": sid, **s, "reason": reason})
                self.end_session(sid)
        return revoked

    def revoke_user(self, user: str, reason: str) -> list[str]:
        self.load()
        out = [sid for sid, s in self.sessions.items() if s["user"] == user]
        for sid in out:
            self.end_session(sid)
        for g in list(self.grants.values()):
            if g.user == user and g.status in ("APPROVED", "PENDING"):
                g.status = "REVOKED"
                self._save_grant(g)
        return out
