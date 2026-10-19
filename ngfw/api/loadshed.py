"""Load shedding: bound the in-flight work on the heavy inference path so an overload
degrades gracefully (fast 503 + Retry-After) instead of exhausting memory/threads.

A firewall that falls over under load fails *open* — the worst outcome. When concurrent
inspection requests exceed ``NGFW_MAX_INFLIGHT`` the API sheds the excess immediately with
HTTP 503, keeping the already-admitted work healthy. The data-plane fast path (deterministic
protections + nftables) is unaffected; shedding only applies to the scored REST ingest.
"""
from __future__ import annotations

import os
import threading

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

# Paths whose work is expensive enough to shed under overload (ML scoring).
SHED_PATHS = ("/api/v1/flows",)


class LoadShedMiddleware(BaseHTTPMiddleware):
    """Reject heavy requests past a concurrency ceiling. Prometheus counter if available."""

    def __init__(self, app, max_inflight: int | None = None):
        super().__init__(app)
        self.max_inflight = max_inflight or int(os.getenv("NGFW_MAX_INFLIGHT", "64"))
        self._lock = threading.Lock()
        self._inflight = 0
        try:
            from prometheus_client import Counter, Gauge
            self._shed = Counter("ngfw_requests_shed_total", "Requests shed due to overload")
            self._gauge = Gauge("ngfw_requests_inflight", "In-flight heavy requests")
        except Exception:  # prometheus optional
            self._shed = self._gauge = None

    def _heavy(self, path: str) -> bool:
        return any(path.startswith(p) for p in SHED_PATHS)

    async def dispatch(self, request: Request, call_next):
        if not self._heavy(request.url.path):
            return await call_next(request)
        with self._lock:
            if self._inflight >= self.max_inflight:
                if self._shed:
                    self._shed.inc()
                return JSONResponse(
                    {"detail": "overloaded: inspection capacity reached, retry shortly",
                     "inflight": self._inflight, "max_inflight": self.max_inflight},
                    status_code=503, headers={"Retry-After": "1"})
            self._inflight += 1
            if self._gauge:
                self._gauge.set(self._inflight)
        try:
            return await call_next(request)
        finally:
            with self._lock:
                self._inflight -= 1
                if self._gauge:
                    self._gauge.set(self._inflight)
