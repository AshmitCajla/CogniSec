"""Helpers shared by the API tests."""
import re

PUBLIC = {"/healthz", "/readyz", "/", "/attack", "/admin", "/api/v1/auth/token", "/authz/{path}"}
FLOW = {"src_ip": "10.10.1.5", "dst_ip": "10.20.0.10", "dst_port": 443, "features": {"fwd_pkts": 3}}


def endpoints(app):
    """Every registered (method, path), checked against a second, independent source."""
    from ngfw.api.routes import walk
    out = {(m, re.sub(r":path}", "}", path)) for path, r in walk(app.routes) for m in r.methods
           if m not in ("HEAD", "OPTIONS")}
    # FastAPI's own schema must not know about any route that the walk missed
    schema = {(m.upper(), p) for p, ops in app.openapi()["paths"].items() for m in ops if m != "head"}
    missed = {(m, p) for m, p in schema if (m, re.sub(r":path}", "}", p)) not in out}
    assert not missed, f"the route walk missed {missed}"
    return sorted(out)


def call(c, method, path, **kw):
    return c.request(method, re.sub(r"{[^}]+}", "x", path), **kw)


def scan(n=30, src="203.0.113.50"):
    return [{"src_ip": src, "dst_ip": "10.20.0.10", "dst_port": p,
             "features": {"proto_tcp": 1, "fwd_pkts": 1, "syn_cnt": 1}} for p in range(1, n)]
