"""Envoy external-authorization (ext_authz) endpoint - a real Zero Trust enforcement point.

Envoy (or any gateway that speaks the ext_authz HTTP protocol) calls this service for every
request to a protected application. The service maps the request to a CogniSecure resource and
asks the Policy Decision Point for a verdict:

* ALLOW   -> 200, with identity/risk headers injected downstream
* STEP_UP -> 401 with a WWW-Authenticate hint (Envoy redirects to MFA)
* DENY    -> 403

This makes CogniSecure enforce Zero Trust at the application layer, not only in the network
firewall. Deploy alongside the API, point Envoy's ext_authz filter at ``/authz``.

Envoy config sketch (docs/envoy-ext-authz.yaml has the full version):
  http_filters:
  - name: envoy.filters.http.ext_authz
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
      http_service:
        server_uri: {uri: cognisecure:8000, cluster: cognisecure, timeout: 0.5s}
        path_prefix: /authz
        authorization_request:
          allowed_headers: {patterns: [{exact: x-user}, {exact: x-role}, {exact: x-device}]}
"""
from __future__ import annotations

import hmac
import os

from fastapi import APIRouter, Request, Response

from ..security.auth import auth_enabled
from ..zerotrust.pdp import AccessRequest

router = APIRouter()

# maps a request path prefix -> CogniSecure resource name (configure per deployment)
PATH_RESOURCES = {
    "/payroll": "payroll-app",
    "/ledger": "ledger-db",
    "/customers": "customer-db",
    "/git": "git-server",
    "/ci": "ci-runner",
    "/": "intranet-portal",
}


def _resource_for(path: str) -> str:
    for prefix, res in PATH_RESOURCES.items():
        if prefix != "/" and (path == prefix or path.startswith(prefix + "/")):
            return res
    return PATH_RESOURCES["/"]


def install(app, ngfw_getter):
    """Attach the ext_authz endpoint; ``ngfw_getter`` returns the live NGFW (for its PDP)."""

    @app.api_route("/authz/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "HEAD"])
    def authz(path: str, request: Request) -> Response:
        h = request.headers
        # Identity headers are only believable from our own proxy, which proves itself with a
        # shared secret and must have authenticated the user and removed client-sent copies.
        want = os.getenv("NGFW_PEP_TOKEN", "")
        if auth_enabled() and not (len(want) >= 16 and hmac.compare_digest(
                h.get("x-cs-pep-token", "").encode(), want.encode())):
            return Response(status_code=403, headers={"x-cs-decision": "deny", "x-cs-reason": "untrusted caller"})
        n = ngfw_getter()
        user = h.get("x-user", "-")
        role = h.get("x-role", "employee")
        device = h.get("x-device", h.get("x-forwarded-for", "unknown"))
        method = h.get("x-original-method", request.method)
        action = {"GET": "read", "HEAD": "read", "POST": "write", "PUT": "write", "DELETE": "admin"}.get(method, "read")
        resource = _resource_for("/" + path)
        mfa = h.get("x-mfa", "").lower() in ("1", "true", "passed")
        src = h.get("x-forwarded-for", "").split(",")[0].strip() or None
        d = n.pdp.evaluate(AccessRequest(user=user, role=role, device=device, resource=resource, action=action,
                                         mfa_passed=mfa, src_ip=src))
        ev = {"type": "zt_access", "severity": {"ALLOW": "info", "STEP_UP": "low", "DENY": "medium"}[d.decision],
              **d.to_dict()}
        n.audit.append(ev)
        n._event(ev)
        if d.decision == "ALLOW":
            return Response(status_code=200, headers={"x-cs-decision": "allow", "x-cs-user": user,
                                                      "x-cs-risk": str(d.risk), "x-cs-session": d.session_id or ""})
        if d.decision == "STEP_UP":
            return Response(status_code=401, headers={"x-cs-decision": "step-up",
                                                      "WWW-Authenticate": "MFA realm=cognisecure",
                                                      "x-cs-reason": "; ".join(d.reasons[-2:])})
        return Response(status_code=403, headers={"x-cs-decision": "deny", "x-cs-reason": "; ".join(d.reasons[-2:])})
