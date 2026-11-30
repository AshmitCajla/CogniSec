"""List every HTTP route of an application, whatever FastAPI version registered it.

Used by the security tests and the API reference. Newer FastAPI versions wrap included routers in
objects that a simple walk of ``app.routes`` skips. That once hid 13 routes from the test that
checks authentication, so :func:`walk` fails if it meets anything it cannot look inside.
"""
from __future__ import annotations

from starlette.routing import Mount, Route, WebSocketRoute


def walk(routes, prefix: str = ""):
    """Yield ``(path, route)`` for each HTTP route, including those in included routers."""
    for r in routes:
        inner = getattr(r, "original_router", None)
        if isinstance(r, Mount):
            yield from walk(r.routes or [], prefix + r.path)      # static files have no routes
        elif getattr(r, "methods", None):
            yield prefix + r.path, r
        elif inner is not None:
            # make_router() sets its own prefix, so its routes already have full paths
            yield from walk(inner.routes, prefix)
        elif isinstance(r, (Route, WebSocketRoute)) or type(r).__name__.endswith("WebSocketRoute"):
            continue
        else:
            raise RuntimeError(f"cannot list the routes inside {type(r).__name__}; update ngfw/api/routes.py")
