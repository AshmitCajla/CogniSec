"""Install, monitor, detect, explain, block, audit and recover, with real packets."""
import json
import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request

import pytest

from tests.enforcement.conftest import ATT4, ATT6, SRV4, SRV6, in_ns, kernel, tcp_ok

PW = "Journey-Test-Phrase-81"
PORT = "8055"
BASE = f"http://127.0.0.1:{PORT}"


def cli(*args, stdin=""):
    r = subprocess.run([sys.executable, "-m", "ngfw.cli", *args], input=stdin, capture_output=True, text=True, cwd="/app")
    assert r.returncode == 0, r.stdout + r.stderr
    return r.stdout


def scan(dst, first, count=60):
    """A TCP connect scan of ``count`` ports, as nmap -sT does."""
    in_ns("attacker", f"""
import socket
for p in range({first}, {first + count}):
    s = socket.socket(socket.AF_INET6 if ':' in {dst!r} else socket.AF_INET); s.settimeout(0.05)
    s.connect_ex(({dst!r}, p)); s.close()""")


class Product:
    def __init__(self, tmp, plane):
        self.env, self.token, self.proc = str(tmp / "cs.env"), None, None
        self.log = open(tmp / "service.log", "w+")
        extra = ["--interface", "gw1"] if plane == "capture" else []
        out = cli("setup", "--yes", "--mode", "gateway", "--mgmt", "192.0.2.10", "--confirm-enforcement",
                  "--env", self.env, "--data", str(tmp / "data"), "--admin", "owner", "--password-stdin",
                  "--dataplane", plane, *extra, stdin=PW + "\n")
        assert "\nREADY" in out

    def start(self):
        self.proc = subprocess.Popen([sys.executable, "-m", "ngfw.cli", "run", "--env", self.env, "--port", PORT],
                                     cwd="/app", stdout=self.log, stderr=subprocess.STDOUT)
        self.wait(lambda: self.http("/readyz", auth=False)[0] == 200, 90, "the service to be ready")
        status, body = self.http("/api/v1/auth/token", {"username": "owner", "password": PW}, auth=False)
        assert status == 200
        self.token = body["access_token"]
        time.sleep(4)                       # let the sensor attach

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            return self.proc.wait(40)

    def http(self, path, body=None, auth=True, method=None):
        headers = {"Content-Type": "application/json"}
        if auth:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(BASE + path, json.dumps(body).encode() if body is not None else None, headers,
                                     method=method or ("POST" if body is not None else "GET"))
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, None
        except OSError:
            return 0, None

    def get(self, path):
        status, body = self.http("/api/v1" + path)
        assert status == 200, (path, status)
        return body

    def wait(self, cond, seconds, what):
        deadline = time.time() + seconds
        while not cond():
            if time.time() > deadline or self.proc.poll() is not None:
                self.log.flush()
                self.log.seek(0)
                pytest.fail(f"timed out waiting for {what}\n" + self.log.read()[-3500:])
            time.sleep(0.4)

    def rule_for(self, ip):
        return next((r for r in self.get("/rules") if r["src_ip"] == ip and r["action"] == "BLOCK"), None)


@pytest.fixture(params=["capture", "nfqueue"])
def product(request, tmp_path):
    p = Product(tmp_path, request.param)
    p.plane = request.param
    p.start()
    yield p
    p.stop()
    p.log.close()


def test_full_journey(product):
    p = product
    # normal traffic passes, and the device appears
    assert tcp_ok(SRV4) and tcp_ok(SRV6)
    p.wait(lambda: any(h["ip"] == ATT4 for h in p.get("/hosts")), 40, "the device to appear")

    # a new installation is in shadow mode: the attack is seen but nothing is blocked
    scan(SRV4, 1000)
    if p.plane == "capture":
        p.wait(lambda: any(a["src_ip"] == ATT4 and a.get("enforcement") == "suppressed" for a in p.get("/alerts")),
               40, "a shadow-mode alert")
    else:       # v1.2.0 said nothing here: inline shadow-mode decisions were not reported
        p.wait(lambda: any(e.get("src_ip") == ATT4 and e.get("enforcement") == "suppressed" and e.get("sensor")
                           for e in p.get("/events?limit=2000")), 40, "an inline shadow-mode decision")
    assert tcp_ok(SRV4) and not p.rule_for(ATT4)

    # the administrator turns on assisted mode; the next scan is really blocked
    assert p.http("/api/v1/safety/mode?mode=assisted", {})[0] == 200
    time.sleep(16)                          # the data plane picks up the mode; the old scan ages out
    started = time.time()
    scan(SRV4, 2000)
    p.wait(lambda: p.rule_for(ATT4), 40, "the attacker to be blocked")
    print(f"\n{p.plane}: rule visible {time.time() - started:.1f}s after the scan began")
    rule = p.rule_for(ATT4)
    p.wait(lambda: p.rule_for(ATT4)["enforcement"] == "enforced", 10, "the API to confirm enforcement")
    assert rule["rule_id"] in kernel()
    assert not tcp_ok(SRV4) and tcp_ok(SRV6)                        # only the attacker's address is blocked
    assert p.get("/firewall/status")["kernel_packets"][rule["rule_id"]] > 0

    # there is an explained alert, the dashboard agrees, and the audit log is intact
    p.wait(lambda: any(a["src_ip"] == ATT4 for a in p.get("/alerts")), 40, "an alert for the attack")
    alert = next(a for a in p.get("/alerts") if a["src_ip"] == ATT4)
    assert alert["rationale"] and alert["recommended_response"]
    assert next(h for h in p.get("/hosts") if h["ip"] == ATT4)["status"] == "blocked"
    v = p.get("/audit/verify")
    assert v["valid"] and v["keyed"] and v["records_checked"] > 3
    assert p.http(f"/api/v1/alerts/{alert['flow_id']}", {"status": "resolved", "note": "lab"}, method="PUT")[0] == 200

    # a restart keeps the block in force the whole time
    assert p.stop() == 0
    assert not tcp_ok(SRV4)
    p.start()
    assert not tcp_ok(SRV4) and p.rule_for(ATT4)

    # the administrator unblocks the device, and traffic returns
    assert p.http(f"/api/v1/hosts/{ATT4}/unblock", {})[0] == 200
    unblocked = time.time()
    assert "drop" not in kernel()                       # the kernel rule goes immediately
    p.wait(lambda: tcp_ok(SRV4), 3, "traffic to recover after the unblock")
    print(f"{p.plane}: traffic recovered within {time.time() - unblocked:.1f}s of the unblock")
    time.sleep(6)                                       # several reconcile cycles: it must not come back
    assert tcp_ok(SRV4) and not p.rule_for(ATT4) and "drop" not in kernel()
    assert p.get("/audit/verify")["valid"]


def test_normal_traffic_is_never_blocked(product):
    """Real benign traffic. The AI may misjudge it, but must not act on it by itself."""
    p = product
    p.http("/api/v1/safety/mode?mode=autonomous", {})       # the most permissive mode
    time.sleep(4)
    for _ in range(25):
        assert tcp_ok(SRV4) and tcp_ok(SRV6)
        time.sleep(1.1)
    time.sleep(20)
    s = p.get("/summary")
    wrong = {k: v for k, v in s["class_counts"].items() if k != "BENIGN"}
    print(f"\n{p.plane}: {sum(s['class_counts'].values())} benign flows scored, {sum(wrong.values())} "
          f"misclassified {wrong}")
    assert sum(s["class_counts"].values()) >= 40            # traffic really was analysed
    assert p.get("/rules") == [] and tcp_ok(SRV4) and tcp_ok(SRV6)


BROWSE = """
import concurrent.futures as cf, socket, sys, time
hosts = sys.argv[1:]
def visit(i):
    h = hosts[i % len(hosts)]
    try:
        s = socket.create_connection((h, 8088), timeout=3)
        s.sendall(b'GET / HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n'); ok = s.recv(100)[:2] == b'ok'; s.close(); return ok
    except OSError: return False
with cf.ThreadPoolExecutor(20) as ex: print(sum(ex.map(visit, range(240))))
"""


SITES = """
import socket, threading, time
def serve(f, a):
    s = socket.socket(f); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if f == socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((a, 8088)); s.listen(256)
    if f == socket.AF_INET6: print('ready', flush=True)
    while True:
        c, _ = s.accept(); threading.Thread(target=reply, args=(c,), daemon=True).start()
def reply(c):
    c.recv(1000); c.sendall(b'ok' + b'x' * 5000); c.close()
threading.Thread(target=serve, args=(socket.AF_INET, '0.0.0.0'), daemon=True).start()
serve(socket.AF_INET6, '::')
"""


def test_busy_browsing_is_never_blocked(product):
    """240 successful connections to 40 servers, 20 at a time. v1.2.0 blocked this in inline mode."""
    p = product
    p.http("/api/v1/safety/mode?mode=autonomous", {})
    time.sleep(4)
    more4, more6 = [f"10.99.2.{n}" for n in range(10, 30)], [f"fd99:2::{n}" for n in range(10, 30)]
    for ip in more4:
        subprocess.run(["ip", "-n", "server", "addr", "replace", f"{ip}/24", "dev", "eth0"], check=True)
    for ip in more6:
        subprocess.run(["ip", "-n", "server", "-6", "addr", "replace", f"{ip}/64", "dev", "eth0", "nodad"], check=True)
    web = subprocess.Popen(["ip", "netns", "exec", "server", sys.executable, "-c", SITES],
                           stdout=subprocess.PIPE, text=True)
    try:
        assert web.stdout.readline().strip() == "ready"
        r = subprocess.run(["ip", "netns", "exec", "attacker", sys.executable, "-c", BROWSE, *more4, *more6],
                           capture_output=True, text=True, timeout=60)
    finally:
        web.kill()
    assert r.returncode == 0, r.stderr
    done = int(r.stdout)
    time.sleep(20)          # long enough for timeouts, idle flows and the API's own rules
    print(f"\n{p.plane}: {done} of 240 connections succeeded, rules: {p.get('/rules')}")
    assert done >= 235 and p.get("/rules") == []
    assert tcp_ok(SRV4) and tcp_ok(SRV6)
    sensor = p.get("/sensors")[0]
    assert not sensor["stale"] and sensor["stats"]["flows_lost"] == 0 and sensor["stats"]["flows_sent"] > 200


def test_trusted_device_is_never_blocked_even_when_scanning(product):
    p = product
    p.http("/api/v1/safety/mode?mode=autonomous", {})
    assert p.http(f"/api/v1/hosts/{ATT4}/trust", {})[0] == 200
    time.sleep(5)
    scan(SRV4, 4000, 100)
    time.sleep(22)
    assert not p.rule_for(ATT4) and tcp_ok(SRV4)


def test_ipv6_scan_is_blocked(product):
    p = product
    p.http("/api/v1/safety/mode?mode=assisted", {})
    time.sleep(4)
    scan(SRV6, 3000)
    p.wait(lambda: p.rule_for(ATT6), 40, "the IPv6 attacker to be blocked")
    assert not tcp_ok(SRV6) and tcp_ok(SRV4)


def test_sensor_crash_stops_the_service_and_keeps_blocks(product):
    p = product
    assert p.http("/api/v1/rules", {"action": "BLOCK", "src_ip": ATT4, "ttl_seconds": None})[0] == 200
    assert not tcp_ok(SRV4)
    module = "ngfw.dataplane.nfqueue" if p.plane == "nfqueue" else "ngfw.capture.live"
    killed = 0
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{pid}/cmdline") as f:
                if module in f.read():
                    os.kill(int(pid), signal.SIGKILL)
                    killed += 1
        except OSError:
            continue
    assert killed == 1
    assert p.proc.wait(40) == 1             # reported as a failure, so a service manager restarts it
    assert not tcp_ok(SRV4)                 # existing blocks hold
    assert tcp_ok(SRV6)                     # other traffic still flows (documented fail-open)
    p.start()
    assert not tcp_ok(SRV4)
