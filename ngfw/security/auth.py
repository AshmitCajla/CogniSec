"""Authentication and authorisation for the CogniSecure API.

* **Deny by default.** :class:`~ngfw.security.middleware.AuthMiddleware` rejects every API,
  metrics, docs and WebSocket request without valid credentials. Routes add a minimum role.
* **Server-side sessions.** A JWT is only valid while its session record exists, so logout,
  password changes and account changes take effect at once. Sessions have an absolute and an
  idle timeout. The role always comes from the stored account, never from the token.
* Browsers use an HttpOnly, SameSite=Strict cookie. Changes made with it also need the
  ``X-CogniSecure`` header, which another website cannot send without a CORS grant.
* API keys for machines are hashed at rest. ``collector`` keys can submit flows and nothing else.
* Accounts lock after repeated failures, including wrong two-step codes. Passwords use bcrypt.
* Two-step sign-in (:mod:`ngfw.security.mfa`) can be required for administrators or everyone.
  Until someone who needs it sets it up, their session can do nothing else.
* External OIDC tokens are accepted when ``OIDC_JWKS_URL``, ``OIDC_ISSUER`` and
  ``OIDC_AUDIENCE`` are all set.

Roles: ``collector`` < ``viewer`` (read) < ``analyst`` (act on incidents) < ``admin``.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass

import bcrypt
import jwt
from fastapi import Depends, HTTPException
from starlette.requests import HTTPConnection

from ..state.store import MemoryStore
from . import mfa as mfa_module
from .mfa import Mfa, MfaError

ROLES = ["viewer", "analyst", "admin"]
KEY_ROLES = ["collector", *ROLES]
ROLE_RANK = {r: i for i, r in enumerate(KEY_ROLES)}
ALGO = "HS256"
COOKIE = "cs_session"
CSRF_HEADER = "x-cognisecure"
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
MIN_PASSWORD = 12
MAX_FAILURES = 5
LOCK_SECONDS = 900
_USERNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}")

# Secrets that must never protect a deployment (shipped placeholders and common defaults).
WEAK_SECRETS = {"", "dev-insecure-secret-change-me", "please-change-me", "changeme", "change-me",
                "change-me-in-prod", "secret", "password", "admin"}
# Used when JWT_SECRET is unset: unguessable, and sessions simply end when the process restarts.
_EPHEMERAL_SECRET = secrets.token_urlsafe(48)


class AuthError(ValueError):
    """A request about accounts or credentials was not acceptable."""


def is_prod() -> bool:
    return os.getenv("NGFW_ENV", "dev") == "prod"


def live_enforcement() -> bool:
    return os.getenv("NGFW_EXECUTE") == "1" and os.getenv("NGFW_BACKEND") == "nftables"


def auth_enabled() -> bool:
    """Auth is on unless disabled for a demo. It can never be off in production or when this
    process changes the real firewall."""
    return not (os.getenv("AUTH_DISABLED") == "1" and not is_prod() and not live_enforcement())


def validate_startup() -> list[str]:
    """Fatal misconfigurations. Empty means OK. Local development without enforcement is exempt."""
    problems: list[str] = list(mfa_module.problems())
    if live_enforcement():
        if os.getenv("AUTH_DISABLED") == "1":
            problems.append("AUTH_DISABLED=1 is not allowed while enforcing real firewall rules.")
        if not os.getenv("NGFW_MGMT_CIDRS", "").strip():
            problems.append("NGFW_MGMT_CIDRS must name your management network before enforcing, so a rule "
                            "cannot lock you out.")
    if not is_prod():
        return problems
    if os.getenv("AUTH_DISABLED") == "1":
        problems.append("AUTH_DISABLED=1 is not allowed when NGFW_ENV=prod (auth must be on).")
    sec = os.getenv("JWT_SECRET", "")
    if not os.getenv("OIDC_JWKS_URL") and (sec in WEAK_SECRETS or len(sec) < 32):
        problems.append("JWT_SECRET must be a strong value (>=32 chars, not a placeholder) in prod, "
                        "or configure an external OIDC issuer.")
    if os.getenv("OIDC_JWKS_URL"):
        if not os.getenv("OIDC_JWKS_URL", "").startswith("https://"):
            problems.append("OIDC_JWKS_URL must use https.")
        if not (os.getenv("OIDC_ISSUER") and os.getenv("OIDC_AUDIENCE")):
            problems.append("OIDC_ISSUER and OIDC_AUDIENCE are required with OIDC_JWKS_URL.")
    if len(os.getenv("NGFW_AUDIT_KEY", "")) < 32:
        problems.append("NGFW_AUDIT_KEY (>=32 chars) is required in prod so the audit log cannot be rewritten.")
    if os.getenv("NGFW_STATE", "memory") == "memory":
        problems.append("NGFW_STATE must be sqlite or redis in prod; memory loses rules and users on restart.")
    boot = os.getenv("BOOTSTRAP_ADMIN", "")
    if ":" in boot:
        _, pw = boot.split(":", 1)
        if pw in WEAK_SECRETS or len(pw) < MIN_PASSWORD:
            problems.append(f"BOOTSTRAP_ADMIN password is weak; use at least {MIN_PASSWORD} characters.")
    return problems


def check_password_policy(username: str, password: str) -> None:
    if len(password) < MIN_PASSWORD:
        raise AuthError(f"password must be at least {MIN_PASSWORD} characters")
    if len(password.encode()) > 72:
        raise AuthError("password must be at most 72 bytes")     # bcrypt ignores anything longer
    if username.lower() in password.lower() or len(set(password)) < 5:
        raise AuthError("password is too easy to guess")


class _Pwd:
    """Thin bcrypt wrapper (passlib's bundled shim breaks on bcrypt 4.x)."""

    @staticmethod
    def hash(pw: str) -> str:
        return bcrypt.hashpw(pw.encode()[:72], bcrypt.gensalt()).decode()

    @staticmethod
    def verify(pw: str, h: str) -> bool:
        try:
            return bcrypt.checkpw(pw.encode()[:72], h.encode())
        except ValueError:
            return False


_pwd = _Pwd()
# Checked for unknown users too, so response time does not reveal which accounts exist.
_DUMMY_HASH = _Pwd.hash(secrets.token_urlsafe(16))


@dataclass
class Principal:
    subject: str
    role: str
    kind: str = "user"  # user | service | oidc
    session: str | None = None
    must_set_up_mfa: bool = False       # this session may only set up two-step sign-in


class Identity:
    """Local users, API keys, sessions and lockout state, held in a ``StateStore``."""

    def __init__(self, store=None):
        self.store = store if store is not None else MemoryStore()
        self.session_ttl = int(os.getenv("NGFW_SESSION_TTL", "28800"))
        self.idle_ttl = int(os.getenv("NGFW_SESSION_IDLE", "1800"))
        self.max_sessions = max(1, int(os.getenv("NGFW_MAX_SESSIONS", "10")))
        self.lock = threading.RLock()
        self.mfa = Mfa(self.store, self.lock)
        seed = os.getenv("BOOTSTRAP_ADMIN")  # "user:password"
        if seed and ":" in seed:
            u, p = seed.split(":", 1)
            if self.store.hget("users", u) is None:   # never reset an existing password on restart
                self.add_user(u, p, "admin")

    # -- users --------------------------------------------------------------------------
    def add_user(self, username: str, password: str, role: str) -> None:
        if not _USERNAME.fullmatch(username):
            raise AuthError("usernames may use letters, digits and . _ @ - (up to 64 characters)")
        if role not in ROLES:
            raise AuthError(f"role must be one of {', '.join(ROLES)}")
        self.store.hset("users", username, {"username": username, "hash": _pwd.hash(password), "role": role,
                                            "disabled": False, "created": time.time()})

    def create_user(self, username: str, password: str, role: str) -> None:
        check_password_policy(username, password)
        with self.lock:
            if self.store.hget("users", username):
                raise AuthError("that user already exists")
            self.add_user(username, password, role)

    def users(self) -> list[dict]:
        now = time.time()
        return sorted(({"username": u["username"], "role": u["role"], "disabled": u.get("disabled", False),
                        "created": u.get("created"), "mfa": self.mfa.enabled(u["username"]),
                        "locked": self._lock_until(u["username"]) > now} for u in self.store.hvals("users")),
                      key=lambda u: u["username"])

    def _user(self, username: str) -> dict:
        rec = self.store.hget("users", username)
        if not rec:
            raise AuthError("no such user")
        return rec

    def _keep_an_admin(self, username: str) -> None:
        others = [u for u in self.store.hvals("users")
                  if u["role"] == "admin" and not u.get("disabled") and u["username"] != username]
        if not others and not os.getenv("OIDC_JWKS_URL"):
            raise AuthError("this is the last active administrator")

    def update_user(self, username: str, role: str | None = None, disabled: bool | None = None) -> dict:
        with self.lock:
            rec = self._user(username)
            if role is not None and role not in ROLES:
                raise AuthError(f"role must be one of {', '.join(ROLES)}")
            if rec["role"] == "admin" and ((role or "admin") != "admin" or disabled):
                self._keep_an_admin(username)
            if role is not None:
                rec["role"] = role
            if disabled is not None:
                rec["disabled"] = disabled
            self.store.hset("users", username, rec)
        self.revoke_sessions(username)
        return {"username": username, "role": rec["role"], "disabled": rec.get("disabled", False)}

    def delete_user(self, username: str) -> None:
        with self.lock:
            if self._user(username)["role"] == "admin":
                self._keep_an_admin(username)
            self.store.hdel("users", username)
            self.mfa.remove(username)       # a new account with this name must not inherit it
        self.revoke_sessions(username)

    def set_password(self, username: str, password: str) -> None:
        """Set a password, unlock the account and sign out every session."""
        check_password_policy(username, password)
        with self.lock:
            rec = self._user(username)
            rec["hash"] = _pwd.hash(password)
            self.store.hset("users", username, rec)
            self.unlock(username)
        self.revoke_sessions(username)

    # -- login --------------------------------------------------------------------------
    @staticmethod
    def _lock_key(username: str) -> str:
        return hashlib.sha256(username.encode()).hexdigest()[:32]   # bounded, whatever was typed

    def _lock_until(self, username: str) -> float:
        return (self.store.hget("login_failures", self._lock_key(username)) or {}).get("until", 0)

    def unlock(self, username: str) -> None:
        self.store.hdel("login_failures", self._lock_key(username))

    def verify_user(self, username: str, password: str, code: str | None = None) -> str | None:
        """Return the role if everything that this account needs to sign in is right."""
        status, role, _ = self.sign_in(username, password, code)
        return role if status == "ok" else None

    def sign_in(self, username: str, password: str, code: str | None = None) -> tuple[str, str | None, str | None]:
        """(status, role, how the second step was done). Status is ok, mfa_needed or refused.

        ``mfa_needed`` is returned only after the right password. The failure count is cleared only
        when *every* step is right. Otherwise someone who knows the password could reset it between
        guesses, and keep guessing codes.
        """
        if self._lock_until(username) > time.time():
            return "refused", None, None
        rec = self.store.hget("users", username)
        ok = _pwd.verify(password, rec["hash"] if rec else _DUMMY_HASH)
        if rec and ok and not rec.get("disabled"):
            if not self.mfa.enabled(username):
                self.unlock(username)
                return "ok", rec["role"], None
            if not code:
                return "mfa_needed", None, None
            try:
                how = self.mfa.verify(username, code)
            except MfaError as e:       # fail closed: an unreadable secret is never skipped
                logging.getLogger("ngfw.auth").critical("two-step sign-in for %s cannot be checked: %s", username, e)
                how = None
            if how:
                self.unlock(username)
                return "ok", rec["role"], how
        self._failed(username)
        return "refused", None, None

    def _failed(self, username: str) -> None:
        with self.lock:
            key = self._lock_key(username)
            n = (self.store.hget("login_failures", key) or {}).get("n", 0) + 1
            until = time.time() + LOCK_SECONDS if n >= MAX_FAILURES else 0
            self.store.hset("login_failures", key, {"n": n, "until": until}, ttl=LOCK_SECONDS)

    # -- sessions -----------------------------------------------------------------------
    def start_session(self, username: str, role: str) -> str:
        sid, now = secrets.token_urlsafe(24), time.time()
        with self.lock:         # end the oldest sessions if this user has too many
            mine = sorted((s for s in self.store.hvals("sessions") if s["user"] == username), key=lambda s: s["created"])
            for old in mine[:max(0, len(mine) - self.max_sessions + 1)]:
                self.store.hdel("sessions", old["id"])
        self.store.hset("sessions", sid, {"id": sid, "user": username, "created": now, "seen": now},
                        ttl=self.session_ttl)
        return make_token(username, role, self.session_ttl, sid)

    def session_principal(self, claims: dict) -> Principal | None:
        sid = claims.get("jti")
        s = self.store.hget("sessions", sid) if sid else None
        now = time.time()
        if not s or s["user"] != claims.get("sub"):
            return None
        if now - s["seen"] > self.idle_ttl or now - s["created"] > self.session_ttl:
            self.store.hdel("sessions", sid)
            return None
        user = self.store.hget("users", s["user"])
        if not user or user.get("disabled") or user["role"] not in ROLE_RANK:
            return None
        return Principal(s["user"], user["role"], "user", sid,
                         must_set_up_mfa=mfa_module.required_for(user["role"]) and not self.mfa.enabled(s["user"]))

    def touch(self, sid: str) -> None:
        """Record activity (at most once a minute) without reviving a session revoked meanwhile."""
        with self.lock:
            s, now = self.store.hget("sessions", sid), time.time()
            if s and now - s["seen"] > 60:
                s["seen"] = now
                self.store.hset("sessions", sid, s, ttl=max(1, int(s["created"] + self.session_ttl - now)))

    def end_session(self, sid: str) -> None:
        with self.lock:
            self.store.hdel("sessions", sid)

    def revoke_sessions(self, username: str, keep: str | None = None) -> int:
        with self.lock:
            mine = [s["id"] for s in self.store.hvals("sessions") if s["user"] == username and s["id"] != keep]
            for sid in mine:
                self.store.hdel("sessions", sid)
        return len(mine)

    # -- API keys -----------------------------------------------------------------------
    def issue_api_key(self, name: str, role: str = "viewer", days: int | None = None) -> str:
        """``days``: when it stops working. None means never, so revoke it when it is no longer needed."""
        if role not in KEY_ROLES:
            raise AuthError(f"role must be one of {', '.join(KEY_ROLES)}")
        raw = f"csk_{secrets.token_urlsafe(32)}"
        digest = hashlib.sha256(raw.encode()).hexdigest()
        self.store.hset("apikeys", digest[:16], {"id": digest[:16], "name": name[:64], "role": role,
                                                 "hash": digest, "created": time.time(),
                                                 "expires": time.time() + days * 86400 if days else None})
        return raw

    def api_keys(self) -> list[dict]:
        return [{k: v for k, v in r.items() if k != "hash"} for r in self.store.hvals("apikeys")]

    def revoke_api_key(self, key_id: str) -> bool:
        return self.store.hdel("apikeys", key_id)

    def key_principal(self, raw: str) -> Principal | None:
        digest = hashlib.sha256(raw.encode()).hexdigest()
        rec = self.store.hget("apikeys", digest[:16])
        if rec and hmac.compare_digest(rec["hash"], digest) and rec["role"] in ROLE_RANK \
                and (rec.get("expires") is None or time.time() < rec["expires"]):       # it stays listed as expired
            return Principal(f"key:{rec['name']}", rec["role"], "service")
        return None

    def role_for_key(self, raw: str) -> str | None:
        p = self.key_principal(raw)
        return p.role if p else None


# ---- tokens -------------------------------------------------------------------------------

def _secret() -> str:
    s = os.getenv("JWT_SECRET")
    if s and s not in WEAK_SECRETS:
        return s
    if is_prod():
        raise RuntimeError("JWT_SECRET must be set to a strong value in prod")
    return _EPHEMERAL_SECRET


def make_token(sub: str, role: str, ttl: int = 3600, session: str | None = None) -> str:
    now = int(time.time())
    claims = {"sub": sub, "role": role, "iat": now, "exp": now + ttl, "iss": "cognisecure"}
    return jwt.encode({**claims, **({"jti": session} if session else {})}, _secret(), algorithm=ALGO)


def _claims(token: str) -> dict:
    """Verify signature, expiry and issuer. ``JWT_SECRET_PREVIOUS`` allows secret rotation."""
    previous = os.getenv("JWT_SECRET_PREVIOUS", "")
    keys = [_secret(), *([previous] if previous not in WEAK_SECRETS and len(previous) >= 32 else [])]
    for i, key in enumerate(keys):
        try:
            return jwt.decode(token, key, algorithms=[ALGO], issuer="cognisecure",
                              options={"require": ["exp", "sub", "iss"]})
        except Exception:
            if i == len(keys) - 1:
                raise
    raise AuthError("unreachable")


def _decode_local(token: str) -> Principal:
    claims = _claims(token)
    return Principal(subject=claims["sub"], role=claims.get("role", "viewer"), kind="user",
                     session=claims.get("jti"))


_jwks: dict = {"url": None, "client": None}


def _decode_oidc(token: str) -> Principal:
    url = os.environ["OIDC_JWKS_URL"]
    audience, issuer = os.environ["OIDC_AUDIENCE"], os.environ["OIDC_ISSUER"]   # both mandatory
    if not url.startswith("https://"):
        raise AuthError("OIDC_JWKS_URL must use https")
    if _jwks["url"] != url:         # caches keys for 5 minutes and verifies the TLS certificate
        _jwks.update(url=url, client=jwt.PyJWKClient(url, lifespan=300, timeout=5))
    key = _jwks["client"].get_signing_key_from_jwt(token)
    claims = jwt.decode(token, key.key, algorithms=["RS256", "ES256"], audience=audience, issuer=issuer,
                        options={"require": ["exp", "sub", "iss", "aud"]})
    role = claims.get(os.getenv("OIDC_ROLE_CLAIM", "role"), "viewer")
    if isinstance(role, list):  # take the highest granted role
        role = max((r for r in role if r in ROLES), key=lambda r: ROLE_RANK[r], default="viewer")
    return Principal(subject=f"oidc:{claims['sub']}", role=role if role in ROLES else "viewer", kind="oidc")


# ---- request authentication ---------------------------------------------------------------

_identity: Identity | None = None


def set_identity(identity: Identity | None) -> None:
    global _identity
    _identity = identity


def authenticate(conn: HTTPConnection, touch: bool = True) -> Principal | None:
    """Identify the caller of an HTTP request or WebSocket. ``None`` means not authenticated."""
    if not auth_enabled():
        return Principal(subject="anonymous", role="admin", kind="user")
    if _identity is None:
        return None
    key = conn.headers.get("x-api-key")
    if key:     # a credential that was presented must be valid; never fall through to another
        return _identity.key_principal(key)
    header = conn.headers.get("authorization", "")
    from_cookie = not header
    if header and not header.lower().startswith("bearer "):
        return None
    token = header[7:].strip() if header else conn.cookies.get(COOKIE)
    if not token:
        return None
    if from_cookie and conn.scope["type"] == "http" and conn.scope["method"] not in SAFE_METHODS \
            and CSRF_HEADER not in conn.headers:
        return None
    try:
        p = _identity.session_principal(_claims(token))
    except Exception:       # bad signature, expired, malformed: simply not a local session
        p = None
    if p is None and not from_cookie and os.getenv("OIDC_JWKS_URL"):
        try:
            return _decode_oidc(token)
        except Exception:
            return None
    if p and touch and p.session:
        _identity.touch(p.session)
    return p


def current_principal(conn: HTTPConnection) -> Principal:
    p = conn.scope.get("cs_principal") or authenticate(conn)
    if p is None:
        raise HTTPException(401, "authentication required", headers={"WWW-Authenticate": "Bearer"})
    return p


def require(role: str):
    """Dependency factory: require at least ``role``."""
    def dep(p: Principal = Depends(current_principal)) -> Principal:
        if ROLE_RANK.get(p.role, -1) < ROLE_RANK[role]:
            raise HTTPException(403, f"role '{role}' required (you are '{p.role}')")
        return p
    return dep


def require_ingest(p: Principal = Depends(current_principal)) -> Principal:
    """Flow submission can cause blocks, so read-only accounts may not do it."""
    if p.role not in ("collector", "analyst", "admin"):
        raise HTTPException(403, "flow submission needs a collector key, or the analyst or admin role")
    return p
