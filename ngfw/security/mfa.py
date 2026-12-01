"""Two-step sign-in for local accounts: TOTP (RFC 6238) with single-use recovery codes.

* The shared secret must be readable to check a code, so it is **encrypted** (AES-256-GCM) with
  ``NGFW_MFA_KEY``. That key is separate from the database and its backups. The username is
  authenticated too, so one user's record cannot be copied to another account.
* A code works once. Codes from one step (30 seconds) either side are accepted, for clock
  differences, but never one from the same or an earlier step than the last code used.
  Each step is claimed in the shared store, so this holds across processes too.
* Recovery codes are random (80 bits), stored only as hashes, and work once.
* Without the right key, TOTP codes **fail closed**. Recovery codes and the command line still work.

Wrong codes count towards account lockout: see ``Identity.sign_in``.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import struct
import time
from urllib.parse import quote

STEP, DIGITS, WINDOW, RECOVERY_CODES = 30, 6, 1, 10
POLICIES = ("off", "admin", "all")
PENDING_TTL = 600


class MfaError(ValueError):
    """Two-step sign-in cannot be used or changed like this."""


def policy() -> str:
    return os.getenv("NGFW_REQUIRE_MFA", "off").lower()


def required_for(role: str) -> bool:
    p = policy()
    return p == "all" or (p == "admin" and role == "admin") or p not in POLICIES     # a typing mistake must not turn it off


def problems() -> list[str]:
    key, out = os.getenv("NGFW_MFA_KEY", ""), []
    if policy() not in POLICIES:
        out.append(f"NGFW_REQUIRE_MFA must be off, admin or all, not {policy()!r}.")
    if policy() != "off" and len(key) < 32:
        out.append("NGFW_REQUIRE_MFA needs NGFW_MFA_KEY (at least 32 characters).")
    elif key and len(key) < 32:
        out.append("NGFW_MFA_KEY must have at least 32 characters.")
    elif key and key in (os.getenv("JWT_SECRET"), os.getenv("NGFW_AUDIT_KEY")):
        out.append("NGFW_MFA_KEY must be different from the other secrets.")
    return out


def available() -> bool:
    return len(os.getenv("NGFW_MFA_KEY", "")) >= 32


def _cipher():
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = os.getenv("NGFW_MFA_KEY", "")
    if len(key) < 32:
        raise MfaError("two-step sign-in is not set up on this server: NGFW_MFA_KEY is missing")
    return AESGCM(hmac.new(key.encode(), b"cognisecure-mfa-v1", hashlib.sha256).digest())


def _encrypt(username: str, secret: bytes) -> str:
    nonce = secrets.token_bytes(12)
    return base64.b64encode(nonce + _cipher().encrypt(nonce, secret, username.encode())).decode()


def _decrypt(username: str, text: str) -> bytes:
    from cryptography.exceptions import InvalidTag
    raw = base64.b64decode(text)
    try:
        return _cipher().decrypt(raw[:12], raw[12:], username.encode())
    except InvalidTag:
        raise MfaError("the stored two-step secret cannot be read: NGFW_MFA_KEY may have changed") from None


def totp(secret: bytes, step: int) -> str:
    h = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()     # SHA-1 is what RFC 6238 apps use
    at = h[-1] & 15
    return str((struct.unpack(">I", h[at:at + 4])[0] & 0x7FFFFFFF) % 10 ** DIGITS).zfill(DIGITS)


def _hash(username: str, code: str) -> str:
    return hashlib.sha256(f"{username}\0{code}".encode()).hexdigest()   # 80 random bits: no slow hash needed


def new_recovery_codes() -> list[str]:
    raw = [base64.b32encode(secrets.token_bytes(10)).decode().lower() for _ in range(RECOVERY_CODES)]
    return ["-".join(c[i:i + 4] for i in range(0, 16, 4)) for c in raw]


class Mfa:
    """Stored in the ``mfa`` and ``mfa_pending`` namespaces. ``lock`` is the Identity's lock."""

    def __init__(self, store, lock):
        self.store, self.lock = store, lock

    def record(self, username: str) -> dict | None:
        return self.store.hget("mfa", username)

    def enabled(self, username: str) -> bool:
        return self.record(username) is not None

    def begin(self, username: str) -> dict:
        """Make a new secret. Nothing changes until :meth:`confirm` proves that the app has it."""
        if self.enabled(username):
            raise MfaError("two-step sign-in is already on. Turn it off first")
        secret = secrets.token_bytes(20)
        self.store.hset("mfa_pending", username, {"secret": _encrypt(username, secret)}, ttl=PENDING_TTL)
        text = base64.b32encode(secret).decode()
        label = quote(f"CogniSecure:{username}", safe="")
        return {"secret": text, "uri": f"otpauth://totp/{label}?secret={text}&issuer=CogniSecure&digits={DIGITS}&period={STEP}",
                "expires_in_seconds": PENDING_TTL}

    def confirm(self, username: str, code: str, now: float | None = None) -> list[str] | None:
        """Turn it on if ``code`` is right, and return the recovery codes. They are shown only once."""
        with self.lock:
            pending = self.store.hget("mfa_pending", username)
            if pending is None or self.enabled(username):
                raise MfaError("start again: this setup has expired or was already finished")
            step = self._step(_decrypt(username, pending["secret"]), code, -1, now)
            if step is None:
                return None
            codes = new_recovery_codes()
            self.store.hset("mfa", username, {"user": username, "secret": pending["secret"], "last_step": step,
                                              "recovery": [_hash(username, c) for c in codes], "created": time.time()})
            self.store.hdel("mfa_pending", username)
            return codes

    @staticmethod
    def _step(secret: bytes, code: str, last: int, now: float | None) -> int | None:
        current, found = int((time.time() if now is None else now) // STEP), None
        for step in range(current - WINDOW, current + WINDOW + 1):      # always check all of them
            if hmac.compare_digest(totp(secret, step), code) and step > last:
                found = step
        return found

    def verify(self, username: str, code: str, now: float | None = None) -> str | None:
        """"totp" or "recovery" if the code is right. It cannot be used again."""
        code = re.sub(r"[\s-]", "", code or "").lower()
        with self.lock:
            rec = self.record(username)
            if rec is None:
                return None
            if re.fullmatch(r"[0-9]{%d}" % DIGITS, code):
                step = self._step(_decrypt(username, rec["secret"]), code, rec["last_step"], now)
                # the lock covers only this process; a claim is atomic everywhere
                if step is None or not self.store.claim("mfa_used", f"{username}:{rec['created']}:{step}", 600):
                    return None
                self.store.hset("mfa", username, {**rec, "last_step": step})
                return "totp"
            if re.fullmatch(r"[a-z2-7]{16}", code):
                h = _hash(username, "-".join(code[i:i + 4] for i in range(0, 16, 4)))
                left = [x for x in rec["recovery"] if not hmac.compare_digest(x, h)]
                if len(left) < len(rec["recovery"]) and self.store.claim("mfa_used", h, 10 * 366 * 86400):
                    self.store.hset("mfa", username, {**rec, "recovery": left})
                    return "recovery"
            return None

    def replace_recovery_codes(self, username: str) -> list[str]:
        with self.lock:
            rec = self.record(username)
            if rec is None:
                raise MfaError("two-step sign-in is off")
            codes = new_recovery_codes()
            self.store.hset("mfa", username, {**rec, "recovery": [_hash(username, c) for c in codes]})
            return codes

    def remove(self, username: str) -> bool:
        self.store.hdel("mfa_pending", username)
        return self.store.hdel("mfa", username)
