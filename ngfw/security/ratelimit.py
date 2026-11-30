"""Token-bucket rate limiting per client address.

The key is always the network address. Keying on a header would let a caller get a fresh
allowance by changing it. Behind a reverse proxy, start uvicorn with ``--proxy-headers`` and
``--forwarded-allow-ips=<proxy>`` so the address is the real client's.
"""
from __future__ import annotations

import threading
import time
from collections import OrderedDict

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse


class TokenBucket:
    def __init__(self, rate: float = 20.0, burst: int = 40, max_keys: int = 20000):
        self.rate = rate
        self.burst = burst
        self.max_keys = max_keys
        self._mem: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, key: str, cost: float = 1.0) -> bool:
        with self._lock:
            now = time.monotonic()
            tokens, ts = self._mem.pop(key, (self.burst, now))
            tokens = min(self.burst, tokens + (now - ts) * self.rate)
            ok = tokens >= cost
            self._mem[key] = (tokens - cost if ok else tokens, now)
            if len(self._mem) > self.max_keys:
                self._mem.popitem(last=False)
            return ok


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app):
        super().__init__(app)
        self.read = TokenBucket(rate=50, burst=150)
        self.write = TokenBucket(rate=5, burst=20)
        self.ingest = TokenBucket(rate=50, burst=200)
        self.auth = TokenBucket(rate=0.2, burst=10)  # on top of per-account lockout

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if path.startswith("/api/"):
            if path == "/api/v1/auth/token":
                bucket = self.auth
            elif path == "/api/v1/flows":
                bucket = self.ingest
            elif request.method in ("GET", "HEAD", "OPTIONS"):
                bucket = self.read
            else:
                bucket = self.write
            if not bucket.allow(request.client.host if request.client else "unknown"):
                return JSONResponse({"detail": "rate limit exceeded"}, status_code=429,
                                    headers={"Retry-After": "5"})
        return await call_next(request)
