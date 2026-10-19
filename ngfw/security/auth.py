"""Authentication and authorisation for the CogniSecure API.

The prototype API was unauthenticated and CORS-open: anyone who could reach it could delete
firewall rules. This module adds:

* JWT bearer auth. Tokens are issued by ``/api/v1/auth/token`` (local users, bcrypt-hashed)
  or accepted from an external OIDC issuer when ``OIDC_ISSUER``/``OIDC_JWKS_URL`` are set, so
  the same code works in a demo and behind Okta/Entra/Keycloak.
* API keys for machine clients (flow collectors), hashed at rest.
* Role-based access control: ``viewer`` (read dashboards), ``analyst`` (act on incidents,
  approve JIT), ``admin`` (edit rules and policy). Every mutating endpoint declares a role.

Config via env: ``JWT_SECRET`` (required in prod), ``AUTH_DISABLED=1`` to bypass for local demos.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import time
from dataclasses import dataclass

import bcrypt
from fastapi import Depends, Header, HTTPException, Request
from jose import jwt

ROLES = ["viewer", "analyst", "admin"]
ROLE_RANK = {r: i for i, r in enumerate(ROLES)}
ALGO = "HS256"

# Secrets that must never protect a production deployment (shipped placeholders / common defaults).
WEAK_SECRETS = {"", "dev-insecure-secret-change-me", "please-change-me", "changeme",
                "change-me", "secret", "password", "admin"}


def auth_enabled() -> bool:
    """Auth is ON unless explicitly disabled. Disabling is refused in production."""
    return not (os.getenv("AUTH_DISABLED") == "1" and os.getenv("NGFW_ENV", "dev") != "prod")


def validate_startup() -> list[str]:
    """Fatal auth misconfigurations for a production boot. Empty list means OK.

    Enforced only when ``NGFW_ENV=prod`` so demos/dev stay frictionless, but a real deployment
    refuses to start with auth off, a placeholder JWT secret, or a weak bootstrap password.
    """
    problems: list[str] = []
    if os.getenv("NGFW_ENV", "dev") != "prod":
        return problems
    if os.getenv("AUTH_DISABLED") == "1":
        problems.append("AUTH_DISABLED=1 is not allowed when NGFW_ENV=prod (auth must be on).")
    sec = os.getenv("JWT_SECRET", "")
    if not os.getenv("OIDC_JWKS_URL") and (sec in WEAK_SECRETS or len(sec) < 16):
        problems.append("JWT_SECRET must be a strong value (>=16 chars, not a placeholder) in prod, "
                        "or configure an external OIDC issuer.")
    boot = os.getenv("BOOTSTRAP_ADMIN", "")
    if ":" in boot:
        _, pw = boot.split(":", 1)
        if pw in WEAK_SECRETS or len(pw) < 8:
            problems.append("BOOTSTRAP_ADMIN password is weak; set a strong one or omit it and "
                            "create the admin via /api/v1/auth/users.")
    return problems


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


def _secret() -> str:
    s = os.getenv("JWT_SECRET")
    if not s:
        if os.getenv("AUTH_DISABLED") == "1" or os.getenv("NGFW_ENV", "dev") == "dev":
            return "dev-insecure-secret-change-me"
        raise RuntimeError("JWT_SECRET must be set when AUTH is enabled")
    return s


@dataclass
class Principal:
    subject: str
    role: str
    kind: str = "user"  # user | service | oidc


# ---- local user + api-key registry (Redis-backed if a store is provided, else in-memory) ----

class Identity:
    def __init__(self, store=None):
        self.store = store
        self._users: dict[str, dict] = {}
        self._keys: dict[str, dict] = {}
        seed = os.getenv("BOOTSTRAP_ADMIN")  # "user:password"
        if seed and ":" in seed:
            u, p = seed.split(":", 1)
            self.add_user(u, p, "admin")

    def add_user(self, username: str, password: str, role: str) -> None:
        rec = {"username": username, "hash": _pwd.hash(password), "role": role}
        if self.store:
            self.store.hset("users", username, rec)
        else:
            self._users[username] = rec

    def verify_user(self, username: str, password: str) -> str | None:
        rec = self.store.hget("users", username) if self.store else self._users.get(username)
        if rec and _pwd.verify(password, rec["hash"]):
            return rec["role"]
        return None

    def issue_api_key(self, name: str, role: str = "viewer") -> str:
        import secrets
        raw = f"csk_{secrets.token_urlsafe(24)}"
        rec = {"name": name, "role": role, "hash": hashlib.sha256(raw.encode()).hexdigest()}
        kid = hashlib.sha256(raw.encode()).hexdigest()[:16]
        if self.store:
            self.store.hset("apikeys", kid, rec)
        else:
            self._keys[kid] = rec
        return raw

    def role_for_key(self, raw: str) -> str | None:
        kid = hashlib.sha256(raw.encode()).hexdigest()[:16]
        rec = self.store.hget("apikeys", kid) if self.store else self._keys.get(kid)
        if rec and hmac.compare_digest(rec["hash"], hashlib.sha256(raw.encode()).hexdigest()):
            return rec["role"]
        return None


def make_token(sub: str, role: str, ttl: int = 3600) -> str:
    now = int(time.time())
    return jwt.encode({"sub": sub, "role": role, "iat": now, "exp": now + ttl, "iss": "cognisecure"},
                      _secret(), algorithm=ALGO)


def _decode_local(token: str) -> Principal:
    claims = jwt.decode(token, _secret(), algorithms=[ALGO])
    return Principal(subject=claims["sub"], role=claims.get("role", "viewer"), kind="user")


def _decode_oidc(token: str) -> Principal:
    import urllib.request
    import json
    jwks_url = os.environ["OIDC_JWKS_URL"]
    jwks = json.loads(urllib.request.urlopen(jwks_url, timeout=5).read())
    claims = jwt.decode(token, jwks, algorithms=["RS256", "ES256"], audience=os.getenv("OIDC_AUDIENCE"),
                        issuer=os.getenv("OIDC_ISSUER"))
    role_claim = os.getenv("OIDC_ROLE_CLAIM", "role")
    role = claims.get(role_claim, "viewer")
    if isinstance(role, list):  # take the highest granted role
        role = max((r for r in role if r in ROLE_RANK), key=lambda r: ROLE_RANK[r], default="viewer")
    return Principal(subject=claims.get("sub", "oidc"), role=role if role in ROLE_RANK else "viewer", kind="oidc")


# ---- FastAPI dependencies -----------------------------------------------------------------

_identity: Identity | None = None


def set_identity(identity: Identity) -> None:
    global _identity
    _identity = identity


def current_principal(request: Request, authorization: str | None = Header(None),
                      x_api_key: str | None = Header(None)) -> Principal:
    if not auth_enabled():  # explicit demo/dev bypass; refused in prod (see validate_startup)
        return Principal(subject="anonymous", role="admin", kind="user")
    if x_api_key and _identity:
        role = _identity.role_for_key(x_api_key)
        if role:
            return Principal(subject="apikey", role=role, kind="service")
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(None, 1)[1]
        try:
            return _decode_oidc(token) if os.getenv("OIDC_JWKS_URL") else _decode_local(token)
        except Exception:
            raise HTTPException(401, "invalid token")
    raise HTTPException(401, "authentication required")


def require(role: str):
    """Dependency factory: require at least ``role``."""
    def dep(p: Principal = Depends(current_principal)) -> Principal:
        if ROLE_RANK[p.role] < ROLE_RANK[role]:
            raise HTTPException(403, f"role '{role}' required (you are '{p.role}')")
        return p
    return dep
