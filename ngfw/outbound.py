"""The only way CogniSecure makes outgoing HTTP requests with credentials.

* Addresses come from the operator's settings, never from an API request or from traffic.
* Only ``http`` and ``https``. Python's default opener would also read ``file:`` and ``ftp:``.
* **Redirects are refused.** Python would follow them with the same headers, so a redirect could
  send a token to another server, or reach an internal address.
* Replies are limited in size, and certificates are checked as usual.
"""
from __future__ import annotations

import urllib.error
import urllib.request

MAX_REPLY = 64 * 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused: use the final address", headers, fp)


def fetch(req: urllib.request.Request, timeout: float, limit: int = MAX_REPLY) -> bytes:
    if req.type not in ("http", "https"):
        raise ValueError(f"only http and https addresses can be used, not {req.type!r}")
    with urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout) as r:
        body = r.read(limit + 1)
    if len(body) > limit:
        raise ValueError(f"the reply is larger than {limit} bytes")
    return body
