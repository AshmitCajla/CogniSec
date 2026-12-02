"""The protected application in the live lab: a small real HTTP service.

GET /        a page, so a browser or curl shows it is up
GET /health  "ok"
Every request is logged to standard output (docker logs cslive-target).
"""
import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = b"""<!doctype html><title>Northwind Payroll (lab)</title>
<h1>Northwind Payroll</h1><p>Protected lab application behind CogniSecure. This is test data only.</p>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-target"
    sys_version = ""

    def do_GET(self):
        body = b"ok\n" if self.path == "/health" else PAGE
        self.send_response(200)
        self.send_header("Content-Type", "text/plain" if self.path == "/health" else "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        print(json.dumps({"ts": round(time.time(), 3), "client": self.client_address[0],
                          "request": self.requestline}), flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8080)
    a = ap.parse_args()
    ThreadingHTTPServer.daemon_threads = True
    print(f"target listening on 0.0.0.0:{a.port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", a.port), Handler).serve_forever()
