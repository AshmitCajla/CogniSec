"""Private test target on the cloud gateway: http://10.88.0.2:8080 inside namespace cslab.

GET /        a page          GET /health  "ok"          POST /echo  returns the byte count
Every request is one JSON line on standard output (journalctl -u cs-lab-target), so it can be shown
that a blocked client's requests never arrived.
"""
import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = b"""<!doctype html><title>Northwind Payroll (lab)</title>
<h1>Northwind Payroll</h1><p>Private lab application behind the CogniSecure cloud gateway. Test data only.</p>"""
MAX_BODY = 65536


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-target"
    sys_version = ""

    def _send(self, code: int, body: bytes, kind: str = "text/plain") -> None:
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self._send(200, b"ok\n")
        else:
            self._send(200, PAGE, "text/html")

    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self._send(400, b"bad length\n")
        if not 0 <= n <= MAX_BODY:
            return self._send(413, b"too large\n")
        self.rfile.read(n)
        self._send(200, json.dumps({"received": n}).encode() + b"\n", "application/json")

    def log_message(self, fmt, *args):
        print(json.dumps({"ts": round(time.time(), 3), "client": self.client_address[0],
                          "request": self.requestline[:200]}), flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8080)
    a = ap.parse_args()
    ThreadingHTTPServer.daemon_threads = True
    print(f"target listening on 0.0.0.0:{a.port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", a.port), Handler).serve_forever()
