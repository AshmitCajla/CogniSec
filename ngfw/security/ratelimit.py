"""Token-bucket rate limiting, per client (API key / subject / source IP).

Backed by the shared store so the limit is global across workers, or in-memory for a single
node. Applied as FastAPI middleware; mutating and auth endpoints get tighter buckets than
read endpoints.
"""
from __future__ import annotations

import time

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse


class TokenBucket:
    def __init__(self, store=None, rate: float = 20.0, burst: int = 40):
        self.store = store
        self.rate = rate
        self.burst = burst
        self._mem: dict[str, tuple[float, float]] = {}

    def allow(self, key: str, cost: float = 1.0) -> bool:
        now = time.time()
        if self.store is not None:
            rec = self.store.hget("ratelimit", key) or {"tokens": self.burst, "ts": now}
            tokens = min(self.burst, rec["tokens"] + (now - rec["ts"]) * self.rate)
            if tokens < cost:
                self.store.hset("ratelimit", key, {"tokens": tokens, "ts": now}, ttl=60)
                return False
            self.store.hset("ratelimit", key, {"tokens": tokens - cost, "ts": now}, ttl=60)
            return True
        tokens, ts = self._mem.get(key, (self.burst, now))
        tokens = min(self.burst, tokens + (now - ts) * self.rate)
        if tokens < cost:
            self._mem[key] = (tokens, now)
            return False
        self._mem[key] = (tokens - cost, now)
        return True


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, store=None):
        super().__init__(app)
        self.read = TokenBucket(store, rate=50, burst=100)
        self.write = TokenBucket(store, rate=5, burst=15)
        self.auth = TokenBucket(store, rate=0.5, burst=5)  # brute-force protection on login

    def _client(self, request: Request) -> str:
        return (request.headers.get("x-api-key") or request.headers.get("authorization", "")[:32]
                or (request.client.host if request.client else "anon"))

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if path.startswith("/api/"):
            key = self._client(request)
            if path.endswith("/auth/token"):
                bucket = self.auth
            elif request.method in ("POST", "PUT", "DELETE", "PATCH"):
                bucket = self.write
            else:
                bucket = self.read
            if not bucket.allow(f"{request.method}:{key}"):
                return JSONResponse({"detail": "rate limit exceeded"}, status_code=429,
                                    headers={"Retry-After": "1"})
        return await call_next(request)
