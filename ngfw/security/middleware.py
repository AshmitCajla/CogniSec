"""Request-level controls that apply before any route runs (plain ASGI, so WebSockets too)."""
from __future__ import annotations

import hmac
import os
from urllib.parse import urlsplit

from starlette.concurrency import run_in_threadpool
from starlette.requests import HTTPConnection
from starlette.responses import JSONResponse

from .auth import ROLE_RANK, authenticate, is_prod

# Everything under PROTECTED needs credentials unless it is listed in PUBLIC.
PROTECTED = ("/api", "/ws", "/metrics", "/docs", "/redoc", "/openapi.json")
PUBLIC = {"/api/v1/auth/token"}
COLLECTOR_PATHS = {"/api/v1/flows", "/api/v1/sensor/report"}
# All that someone may use before setting up two-step sign-in, if they must have it
MFA_SETUP_PATHS = {"/api/v1/auth/me", "/api/v1/auth/logout", "/api/v1/auth/mfa", "/api/v1/auth/mfa/setup",
                   "/api/v1/auth/mfa/enable"}
MAX_BODY = int(os.getenv("NGFW_MAX_BODY", str(8 * 1024 * 1024)))

HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
    (b"content-security-policy",
     b"default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self'; "
     b"object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"),
]


def _is_protected(path: str) -> bool:
    return any(path == p or path.startswith(p + "/") for p in PROTECTED)


class AuthMiddleware:
    """Deny by default, including unknown paths and routes added later."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        path = scope["path"]
        if not _is_protected(path) or path in PUBLIC:
            return await self.app(scope, receive, send)
        conn = HTTPConnection(scope)
        if path == "/metrics" and self._metrics_token(conn):
            return await self.app(scope, receive, send)
        if scope["type"] == "websocket" and not self._same_origin(conn):
            return await self._refuse(scope, receive, send, 403, "cross-origin WebSocket refused")
        p = await run_in_threadpool(authenticate, conn)      # store and bcrypt work can block
        if p is None:
            return await self._refuse(scope, receive, send, 401, "authentication required")
        if ROLE_RANK.get(p.role, -1) < ROLE_RANK["viewer"] and path not in COLLECTOR_PATHS:
            return await self._refuse(scope, receive, send, 403, "collector keys can only submit flows")
        if p.must_set_up_mfa and path not in MFA_SETUP_PATHS:
            return await self._refuse(scope, receive, send, 403, "set up two-step sign-in first")
        scope["cs_principal"] = p
        await self.app(scope, receive, send)

    @staticmethod
    def _metrics_token(conn: HTTPConnection) -> bool:
        want = os.getenv("NGFW_METRICS_TOKEN", "")
        got = conn.headers.get("authorization", "")
        return len(want) >= 16 and hmac.compare_digest(got.encode(), f"Bearer {want}".encode())

    @staticmethod
    def _same_origin(conn: HTTPConnection) -> bool:
        origin = conn.headers.get("origin")
        if not origin:              # not a browser, so there is no ambient cookie to abuse
            return True
        allowed = [o.strip() for o in os.getenv("CORS_ORIGINS", "").split(",") if o.strip()]
        return origin in allowed or urlsplit(origin).netloc == conn.headers.get("host")

    @staticmethod
    async def _refuse(scope, receive, send, status, detail):
        if scope["type"] == "websocket":
            await receive()
            await send({"type": "websocket.close", "code": 4401 if status == 401 else 4403})
            return
        headers = {"WWW-Authenticate": "Bearer"} if status == 401 else None
        await JSONResponse({"detail": detail}, status_code=status, headers=headers)(scope, receive, send)


class _TooLarge(Exception):
    pass


class HardeningMiddleware:
    """Request size limit (including chunked bodies without a length) and security headers."""

    def __init__(self, app, max_body: int = MAX_BODY):
        self.app = app
        self.max_body = max_body

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        started = exceeded = replaced = False
        extra = HEADERS + ([(b"strict-transport-security", b"max-age=31536000")] if is_prod() else [])
        if _is_protected(scope["path"]):
            extra = extra + [(b"cache-control", b"no-store")]

        async def send_with_headers(msg):
            nonlocal started, replaced
            if replaced:
                return          # the route's own response was replaced by the 413 below
            if exceeded and not started:
                replaced = True     # the framework turned our exception into some other error
                await JSONResponse({"detail": "request body too large"}, status_code=413)(
                    scope, receive, add_headers)
                return
            await add_headers(msg)

        async def add_headers(msg):
            nonlocal started
            if msg["type"] == "http.response.start":
                started = True
                msg = {**msg, "headers": [*msg.get("headers", []), *extra]}
            await send(msg)

        async def too_large():
            await JSONResponse({"detail": "request body too large"}, status_code=413)(
                scope, receive, add_headers)

        length = dict(scope["headers"]).get(b"content-length", b"0")
        if not length.isdigit() or int(length) > self.max_body:
            return await too_large()
        seen = 0

        async def limited():
            nonlocal seen, exceeded
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body", b""))
                if seen > self.max_body:
                    exceeded = True
                    raise _TooLarge
            return msg

        try:
            await self.app(scope, limited, send_with_headers)
        except _TooLarge:
            if not started:
                await too_large()
