"""CogniSecure live demonstration: drive the isolated lab in lab/live/ step by step.

Every step does the real thing and checks the real result. Nothing here simulates a detection,
a firewall rule or a packet. Run the steps through make (see `make help`) or directly:

    python3 scripts/live_demo.py up | health | login | normal | attack | status | approve |
                                 verify-block | undo | verify-recovery | audit | down | clean

Steps that read or change CogniSecure use its API through the HTTPS console address, signed in
as a console user (`login`, with the code from your authenticator app). The session token is kept
in lab/live/.private/ (not in Git, readable only by you) and expires like any console session.
Passwords and two-step secrets are never written to disk or printed.

Kernel state is read straight from the gateway's network namespace with `nft`, and connectivity
is tested with real HTTP requests from the client and attacker containers.
"""
from __future__ import annotations

import getpass
import json
import os
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.join(ROOT, "lab", "live")
PRIVATE = os.path.join(LAB, ".private")
COMPOSE = ["docker", "compose", "-f", os.path.join(LAB, "docker-compose.live.yml")]
IMAGE = os.getenv("CS_IMAGE", "cognisecure/ngfw:live-demo")
PORT = os.getenv("CS_CONSOLE_PORT", "8443")
BASE = f"https://localhost:{PORT}"
ENV = "/var/lib/cognisecure/cs.env"
GATEWAY, CLIENT, ATTACKER, TARGET = "cslive-gateway", "cslive-client", "cslive-attacker", "cslive-target"
TARGET_IP, TARGET_PORT = "10.66.2.10", 8080
SCAN_WINDOW_S = 10          # the inline scan detector's evidence window (NGFW_PROT_WINDOW_S)
CLIENT_IP, ATTACKER_IP = "10.66.1.20", "10.66.1.66"
LAB_NETS = ("cslive_clients", "cslive_servers")
SESSION = os.path.join(PRIVATE, "session.json")
CA = os.path.join(PRIVATE, "console-root.crt")
STATE = os.path.join(PRIVATE, "demo-state.json")       # which approval this demo run is about

GREEN, RED, YELLOW, BOLD, DIM, END = (("\033[32m", "\033[31m", "\033[33m", "\033[1m", "\033[2m", "\033[0m")
                                      if sys.stdout.isatty() else ("",) * 6)


class StepFailed(Exception):
    pass


def say(msg: str = "") -> None:
    print(msg, flush=True)


def ok(msg: str) -> None:
    say(f"  {GREEN}PASS{END}  {msg}")


def bad(msg: str) -> None:
    say(f"  {RED}FAIL{END}  {msg}")


def info(msg: str) -> None:
    say(f"  {DIM}....{END}  {msg}")


def check(cond: bool, good: str, fail: str | None = None) -> bool:
    (ok if cond else bad)(good if cond else (fail or good))
    if not cond:
        raise StepFailed(fail or good)
    return True


# ---------------------------------------------------------------------------------- shell helpers
def run(cmd: list[str], stdin: str | None = None, timeout: float = 120, check_rc: bool = False) -> subprocess.CompletedProcess:
    r = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout)
    if check_rc and r.returncode != 0:
        raise StepFailed(f"{' '.join(cmd[:6])} failed ({r.returncode}): {(r.stderr or r.stdout).strip()[-600:]}")
    return r


def dexec(container: str, *args: str, stdin: str | None = None, timeout: float = 90, user: str | None = None):
    cmd = ["docker", "exec", "-i"]
    if user:
        cmd += ["-u", user]
    return run([*cmd, container, *args], stdin=stdin, timeout=timeout)


def gen(node: str, *args: str, timeout: float = 90) -> tuple[int, list[dict], str]:
    """Run the bounded traffic generator in a lab container. Returns (exit code, JSON lines, text)."""
    r = dexec(node, "python", "/lab/trafficgen.py", *args, timeout=timeout)
    lines = []
    for line in r.stdout.splitlines():
        if line.startswith("{"):
            try:
                lines.append(json.loads(line))
            except ValueError:
                pass
    return r.returncode, lines, r.stdout + r.stderr


def probe(node: str, timeout: float = 3.0) -> dict:
    rc, lines, text = gen(node, "probe", "--dst", TARGET_IP, "--port", str(TARGET_PORT), "--timeout", str(timeout))
    res = lines[-1] if lines else {"ok": False, "detail": text.strip()[-200:]}
    res["ok"] = rc == 0 and res.get("ok", False)
    return res


def running(name: str) -> bool:
    r = run(["docker", "inspect", "-f", "{{.State.Running}}", name])
    return r.returncode == 0 and r.stdout.strip() == "true"


# ---------------------------------------------------------------------------------- kernel readback
def kernel_rules() -> list[dict]:
    """Every rule in CogniSecure's own nftables table, read from the gateway's kernel."""
    r = dexec(GATEWAY, "nft", "-j", "list", "table", "inet", "cognisecure")
    if r.returncode != 0:
        raise StepFailed(f"could not read the kernel's nftables state: {r.stderr.strip()}")
    out = []
    for item in json.loads(r.stdout)["nftables"]:
        rule = item.get("rule")
        if not rule:
            continue
        addrs, verdict, packets = [], None, 0
        for e in rule.get("expr", []):
            m = e.get("match")
            if m and isinstance(m.get("right"), str) and m.get("left", {}).get("payload", {}).get("field") in ("saddr", "daddr"):
                addrs.append(f"{m['left']['payload']['field']} {m['right']}")
            for v in ("drop", "accept", "queue", "reject"):
                if v in e:
                    verdict = v
            if isinstance(e.get("counter"), dict):
                packets += int(e["counter"].get("packets", 0))
            if "limit" in e:
                verdict = verdict or "limit"
        out.append({"chain": rule.get("chain"), "comment": rule.get("comment"), "match": addrs, "verdict": verdict,
                    "packets": packets, "handle": rule.get("handle")})
    return out


def kernel_text(rule_id: str) -> list[str]:
    r = dexec(GATEWAY, "nft", "-a", "list", "table", "inet", "cognisecure")
    return [ln.strip() for ln in r.stdout.splitlines() if rule_id in ln]


def kernel_rules_for(ip: str) -> list[dict]:
    return [k for k in kernel_rules() if any(m.endswith(f" {ip}") for m in k["match"])
            and not str(k["comment"] or "").startswith("cs-")]


# ---------------------------------------------------------------------------------- API
def tls() -> ssl.SSLContext:
    if not os.path.exists(CA):
        fetch_ca()
    return ssl.create_default_context(cafile=CA)


def fetch_ca() -> None:
    r = dexec("cslive-console", "cat", "/data/caddy/pki/authorities/local/root.crt")
    if r.returncode != 0 or "BEGIN CERTIFICATE" not in r.stdout:
        raise StepFailed("could not read the console's certificate authority. Is the lab up? (make live-up)")
    os.makedirs(PRIVATE, mode=0o700, exist_ok=True)
    with open(CA, "w") as f:
        f.write(r.stdout)


def api(method: str, path: str, body=None, token: str | None = None, timeout: float = 20) -> tuple[int, object, dict]:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(BASE + path, json.dumps(body).encode() if body is not None else None, headers,
                                 method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=tls()) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw[:1] in (b"{", b"[") else raw.decode()), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            detail = json.loads(raw)
        except ValueError:
            detail = raw.decode(errors="replace")
        return e.code, detail, {k.lower(): v for k, v in e.headers.items()}
    except (urllib.error.URLError, OSError) as e:
        return 0, str(e), {}


class Session:
    def __init__(self, token: str, user: str):
        self.token, self.user = token, user

    @classmethod
    def load(cls) -> "Session":
        try:
            with open(SESSION) as f:
                d = json.load(f)
        except (OSError, ValueError):
            raise StepFailed("not signed in. Run: make live-login") from None
        s = cls(d["token"], d["user"])
        status, me, _ = api("GET", "/api/v1/auth/me", token=s.token)
        if status != 200:
            raise StepFailed("the saved session has expired or was signed out. Run: make live-login")
        if me.get("must_set_up_mfa"):
            raise StepFailed("this account must set up two-step sign-in first: sign in once in the console")
        return s

    def save(self) -> None:
        os.makedirs(PRIVATE, mode=0o700, exist_ok=True)
        fd = os.open(SESSION, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"token": self.token, "user": self.user, "saved": time.time()}, f)

    def get(self, path: str):
        status, body, _ = api("GET", "/api/v1" + path, token=self.token)
        if status != 200:
            raise StepFailed(f"GET {path} returned {status}: {body}")
        return body

    def post(self, path: str, body=None) -> tuple[int, object]:
        status, out, _ = api("POST", "/api/v1" + path, body if body is not None else {}, token=self.token)
        return status, out


def sign_in(user: str, password: str, code: str | None) -> tuple[int, object, dict]:
    body = {"username": user, "password": password}
    if code:
        body["code"] = code
    return api("POST", "/api/v1/auth/token", body)


def load_state() -> dict:
    try:
        with open(STATE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_state(**kw) -> None:
    d = {**load_state(), **kw}
    os.makedirs(PRIVATE, mode=0o700, exist_ok=True)
    fd = os.open(STATE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(d, f, indent=1)


def wait(cond, seconds: float, every: float = 1.0):
    end = time.time() + seconds
    while True:
        v = cond()
        if v or time.time() > end:
            return v
        time.sleep(every)


def pending_for(s: Session, ip: str) -> dict | None:
    return next((a for a in s.get("/approvals") if a["event"].get("src_ip") == ip), None)


def alerts_for(s: Session, ip: str, since: float = 0) -> list[dict]:
    return [e for e in s.get("/events?limit=2000&only_threats=true")
            if e.get("src_ip") == ip and e.get("type") == "flow" and e.get("ts", 0) >= since
            and e.get("label") not in ("BENIGN", "RULE_MATCH", "UNINSPECTED")]


# ---------------------------------------------------------------------------------- steps
def step_up(a) -> int:
    say(f"{BOLD}CogniSecure live lab: start{END}")
    r = run(["docker", "info", "--format", "{{.OSType}} {{.Architecture}}"])
    check(r.returncode == 0, f"Docker is running ({r.stdout.strip()})", "Docker is not running")
    check(run(["docker", "compose", "version"]).returncode == 0, "Docker Compose is available")
    if not a.skip_build:
        info(f"building {IMAGE} from this checkout (a few minutes the first time)")
        b = run(["docker", "build", "-q", "-t", IMAGE, ROOT], timeout=1800)
        check(b.returncode == 0, f"image {IMAGE} built", f"image build failed: {b.stderr[-800:]}")
    check(run(["docker", "image", "inspect", IMAGE]).returncode == 0, f"image {IMAGE} is present")
    if run(["docker", "image", "inspect", "caddy:2.8-alpine"]).returncode != 0:
        info("pulling caddy:2.8-alpine for the HTTPS console")
        check(run(["docker", "pull", "caddy:2.8-alpine"], timeout=600).returncode == 0, "caddy:2.8-alpine pulled")
    conf = run([*COMPOSE, "config", "-q"])
    check(conf.returncode == 0, "lab configuration is valid", f"lab configuration is not valid: {conf.stderr}")

    have = run([*COMPOSE, "run", "--rm", "--no-deps", "-T", "--entrypoint", "test", "gateway", "-f", ENV])
    if have.returncode != 0:
        say(f"\n{BOLD}First start: creating the gateway's private configuration{END}")
        say("  It is stored only in the lab's Docker volume, never in this folder or in Git.")
        admin = a.admin or os.getenv("CS_ADMIN") or "admin"
        password = os.getenv("CS_ADMIN_PASSWORD") if a.password_from_env else None
        if not password:
            if not sys.stdin.isatty():
                raise StepFailed("no terminal to ask for the administrator password. Run make live-up in a terminal")
            say(f"  Choose a password for the administrator {admin!r} (at least 12 characters; not shown).")
            password = getpass.getpass("  Password: ")
            if getpass.getpass("  Again: ") != password:
                raise StepFailed("the passwords did not match")
        setup = run([*COMPOSE, "run", "--rm", "--no-deps", "-T", "gateway", "python", "-m", "ngfw.cli", "setup",
                     "--yes", "--docker", "--mode", "gateway", "--dataplane", "nfqueue", "--automation", "supervised",
                     "--mgmt", "10.66.9.0/24", "--confirm-enforcement", "--env", ENV,
                     "--data", "/var/lib/cognisecure", "--admin", admin, "--password-stdin"],
                    stdin=password + "\n", timeout=300)
        password = None
        check(setup.returncode == 0 and "READY" in setup.stdout, "gateway configured: inline (NFQUEUE), "
              "supervised automation, AI enforcement off, two-step sign-in required for administrators",
              f"setup failed:\n{(setup.stdout + setup.stderr)[-1500:]}")
    else:
        ok("existing gateway configuration found (in the lab's Docker volume)")

    up = run([*COMPOSE, "up", "-d"], timeout=600)
    check(up.returncode == 0, "lab containers started", f"docker compose up failed: {up.stderr[-1500:]}")
    healthy = wait(lambda: run(["docker", "inspect", "-f", "{{.State.Health.Status}}", GATEWAY]).stdout.strip() == "healthy",
                   180, 2)
    if not healthy:
        say(run(["docker", "logs", "--tail", "60", GATEWAY]).stdout)
    check(bool(healthy), "gateway is healthy (API ready)", "the gateway did not become healthy in 3 minutes")
    if os.path.exists(CA):
        os.remove(CA)          # a new lab may have a new certificate authority

    def console_ready():
        try:
            return api("GET", "/readyz")[0] == 200
        except StepFailed:      # Caddy has not created its certificate authority yet
            return False
    check(bool(wait(console_ready, 60, 2)), "HTTPS console is answering", "the HTTPS console did not answer in 60 s")
    rc = health(quiet=False)
    if rc:
        return rc
    say(f"""
{BOLD}The live lab is running.{END}
  Console      : {BASE}   (Caddy's local certificate: your browser warns once; the CA is in
                 lab/live/.private/console-root.crt after the first API step if you want to trust it)
  First sign-in: the administrator, then set up two-step sign-in with an authenticator app when
                 the console asks. Keep the recovery codes. See docs/TONIGHT_LIVE_DEMO.md section C.
  Next         : make live-login     sign this terminal in (password and authenticator code)
                 make live-normal    ordinary traffic from the client
""")
    return 0


def health(quiet: bool = False) -> int:
    say(f"{BOLD}Health and isolation{END}")
    failures = 0

    def t(cond, good, fail=None):
        nonlocal failures
        try:
            check(cond, good, fail)
        except StepFailed:
            failures += 1

    for name in (GATEWAY, "cslive-console", TARGET, CLIENT, ATTACKER):
        t(running(name), f"{name} is running", f"{name} is not running")
    for name in ("cslive-target-route-1", "cslive-client-route-1", "cslive-attacker-route-1", "cslive-mgmt-guard-1"):
        r = run(["docker", "inspect", "-f", "{{.State.ExitCode}} {{.State.Status}}", name])
        t(r.returncode == 0 and r.stdout.split()[:2] == ["0", "exited"], f"{name.split('-')[1]} one-shot setup finished",
          f"{name} did not set its route: {r.stdout.strip() or r.stderr.strip()}")
    r = dexec(GATEWAY, "ip", "route", "show", "default")
    t("10.66.9.1" in r.stdout, "the gateway's default route uses the management network",
      f"the gateway's default route is not on the management network: {r.stdout.strip()}")
    status = run(["docker", "inspect", "-f", "{{.State.Health.Status}}", GATEWAY]).stdout.strip()
    t(status == "healthy", "gateway health check passes", f"gateway health is {status!r}")
    st, body, _ = api("GET", "/readyz")
    t(st == 200, "API ready through the HTTPS console address", f"readyz through {BASE} returned {st}: {body}")
    st, body, _ = api("GET", "/")
    t(st == 200 and "<" in str(body), "console page is served", f"console page returned {st}")
    st, body, _ = api("GET", "/api/v1/rules")
    t(st == 401, "the API refuses requests without a sign-in (401)", f"/api/v1/rules without a sign-in returned {st}")
    q = dexec(GATEWAY, "nft", "list", "chain", "inet", "cognisecure", "cs_inspect")
    t(q.returncode == 0 and "queue" in q.stdout, "inline inspection is installed in the gateway's kernel (NFQUEUE)",
      "the NFQUEUE inspection chain is missing")
    procs = dexec(GATEWAY, "python", "-c",
                  "import os;me=str(os.getpid());print(sum(open(f'/proc/{p}/cmdline').read().split(chr(0))[1:3]=="
                  "['-m','ngfw.dataplane.nfqueue'] for p in os.listdir('/proc') if p.isdigit() and p!=me))")
    t(procs.stdout.strip() == "1", "the inline sensor process is running", f"inline sensor processes: {procs.stdout.strip()}")
    for net in LAB_NETS:
        r = run(["docker", "network", "inspect", "-f",
                 '{{index .Options "com.docker.network.bridge.enable_ip_masquerade"}}', net])
        t(r.stdout.strip() == "false", f"{net}: Docker's NAT to the outside is off",
          f"{net} has NAT to the outside: {r.stdout.strip() or r.stderr.strip()}")
    for node in (CLIENT, ATTACKER, TARGET):
        r = dexec(node, "ip", "route", "show", "default")
        t(r.returncode == 0 and r.stdout.strip() == "", f"{node.split('-')[1]} has no default route",
          f"{node} has a default route: {r.stdout.strip()}")
    r = dexec(ATTACKER, "python", "/lab/trafficgen.py", "probe", "--dst", "1.1.1.1")
    t(r.returncode == 2 and "REFUSED" in r.stderr, "the traffic generator refuses destinations outside the lab",
      f"the generator did not refuse a public address: {r.returncode} {r.stderr.strip()}")
    g = dexec(GATEWAY, "nft", "list", "table", "inet", "cslive_mgmt")
    t(g.returncode == 0 and "8443" in g.stdout, "management guard installed (console only from this computer)",
      f"the management guard table is missing: {g.stderr.strip()}")
    reach = dexec(ATTACKER, "python", "-c",
                  "import socket\nfor h,p in (('10.66.1.2',8000),('10.66.1.2',8443),('10.66.9.2',8443)):\n"
                  " s=socket.socket();s.settimeout(1.5);print(h,p,s.connect_ex((h,p)));s.close()")
    codes = [ln.split()[-1] for ln in reach.stdout.splitlines()]
    t(len(codes) == 3 and all(c != "0" for c in codes), "the attacker cannot reach the API or the console",
      f"the attacker reached a management port: {reach.stdout.strip()}")
    p = probe(CLIENT)
    t(p["ok"], f"client reaches the target through the gateway ({p.get('detail')})",
      f"client cannot reach the target: {p.get('detail')}")
    say(f"\n{GREEN}All health checks passed.{END}" if not failures else f"\n{RED}{failures} health check(s) failed.{END}")
    return 1 if failures else 0


def step_health(a) -> int:
    return health()


def step_login(a) -> int:
    say(f"{BOLD}Sign this terminal in to the console API{END}")
    user = a.user or input("  User name: ").strip()
    password = getpass.getpass("  Password (not shown): ")
    status, body, headers = sign_in(user, password, None)
    if status == 401 and headers.get("x-mfa-required") == "1":
        code = input("  Code from your authenticator app (or a recovery code): ").strip()
        status, body, headers = sign_in(user, password, code)
    password = None
    if status != 200:
        raise StepFailed(f"sign-in refused ({status}): {body.get('detail') if isinstance(body, dict) else body}")
    s = Session(body["access_token"], user)
    st, me, _ = api("GET", "/api/v1/auth/me", token=s.token)
    if me.get("must_set_up_mfa"):
        raise StepFailed("signed in, but this account must set up two-step sign-in first. Open the console, sign in, "
                         "and follow the two-step setup. Then run make live-login again")
    s.save()
    ok(f"signed in as {user} ({me.get('role')}); session saved in lab/live/.private/ (mode 600)")
    return 0


def sensor_flows(s: Session) -> int:
    sensors = s.get("/sensors")
    return sum(int(x.get("stats", {}).get("flows_sent", 0)) for x in sensors)


def step_normal(a) -> int:
    say(f"{BOLD}Normal traffic: the client uses the application{END}")
    s = None
    try:
        s = Session.load()
        before = sensor_flows(s)
    except StepFailed as e:
        info(f"not signed in, so the sensor's counters are not shown ({e})")
    rc, lines, text = gen(CLIENT, "normal", "--dst", TARGET_IP, "--port", str(TARGET_PORT), "--count", str(a.count),
                          "--rate", "4", "--seconds", "30", timeout=60)
    say("  " + text.strip().replace("\n", "\n  "))
    res = lines[-1] if lines else {}
    check(rc == 0 and res.get("succeeded") == a.count, f"{res.get('succeeded')}/{a.count} requests from the client "
          f"{CLIENT_IP} succeeded", f"client traffic failed: {res}")
    p = probe(ATTACKER)
    check(p["ok"], f"the attacker's address {ATTACKER_IP} can also reach the target before the test ({p['detail']})",
          f"the attacker cannot reach the target before the test: {p['detail']}")
    if s:
        grew = wait(lambda: sensor_flows(s) > before, 30, 2)
        check(bool(grew), f"the inline sensor reported the flows ({sensor_flows(s) - before} new)",
              "the sensor did not report any new flow within 30 s")
        hosts = {h["ip"] for h in s.get("/hosts")}
        check(CLIENT_IP in hosts, f"the client {CLIENT_IP} appears in the device list", "the client is not in the device list")
    return 0


def step_attack(a) -> int:
    say(f"{BOLD}Controlled attack: TCP connect scan from the attacker{END}")
    say(f"  Source {ATTACKER_IP} -> destination {TARGET_IP}, ports {a.ports}, {a.rate}/s, hard limit 30 s.")
    say("  Detector: the inline port-scan rule (15 refused connections to different ports within 10 s),")
    say("  the same one the release's 53 kernel tests and 26 live-gateway tests exercise.")
    s = Session.load()
    started = time.time()
    rc, lines, text = gen(ATTACKER, "scan", "--dst", TARGET_IP, "--ports", a.ports, "--rate", str(a.rate),
                          "--seconds", "30", timeout=60)
    scan_ended = time.time()
    say("  " + text.strip().replace("\n", "\n  "))
    res = lines[-1] if lines else {}
    check(rc == 0 and res.get("attempts", 0) > 0, f"{res.get('attempts')} connection attempts sent "
          f"({res.get('refused')} refused, {res.get('open')} open, {res.get('no_answer')} unanswered)")
    alert = wait(lambda: alerts_for(s, ATTACKER_IP, started - 5), 40, 2)
    check(bool(alert), "the sensor raised a real detection for the attacker", "no detection arrived within 40 s")
    e = alert[-1]
    say(f"     {e.get('label')} by {e.get('detector')}: {e.get('rationale')}")
    say(f"     enforcement: {e.get('enforcement')}")
    pa = wait(lambda: pending_for(s, ATTACKER_IP), 20, 1)
    check(bool(pa), f"a response is waiting for approval: {pa and pa['id']} ({pa and pa['action']}, playbook "
          f"{pa and pa['playbook']})", "no approval request was created")
    check(not kernel_rules_for(ATTACKER_IP), "nothing has been blocked yet: no kernel rule for the attacker",
          "a kernel rule already exists for the attacker before approval")
    save_state(approval=pa["id"], attack_started=started, scan_ended=scan_ended)
    say("\n  Next: review it in the console (Response > Approvals), or run: make live-approve")
    return 0


def step_status(a) -> int:
    s = Session.load()
    sm = s.get("/summary")
    say(f"{BOLD}Status{END}  automation: {sm.get('safety_mode')}   AI enforcement: "
        f"{'ON' if sm.get('ml_enforcement') else 'off (recommendations only)'}   pending approvals: "
        f"{sm.get('pending_approvals')}")
    for x in s.get("/sensors"):
        st = x.get("stats", {})
        say(f"  sensor {x['sensor']}: {'STALE' if x.get('stale') else 'reporting'}, packets {st.get('packets')}, "
            f"flows sent {st.get('flows_sent')}, dropped {st.get('dropped')}")
    say(f"{BOLD}Detections for {ATTACKER_IP}{END}")
    for e in alerts_for(s, ATTACKER_IP)[-5:]:
        say(f"  {time.strftime('%H:%M:%S', time.localtime(e['ts']))}  {e.get('label')}  {e.get('detector')}  "
            f"{e.get('enforcement')}  {e.get('rationale', '')[:90]}")
    say(f"{BOLD}Approvals{END}")
    for p in s.get("/approvals"):
        say(f"  {p['id']}  {p['action']}  {p['event'].get('src_ip')}  {p['event'].get('label')}  pending")
    say(f"{BOLD}Rules (API){END}")
    for r in s.get("/rules"):
        say(f"  {r['rule_id']}  {r['action']}  {r.get('src_ip')}  {r.get('enforcement')}  {r.get('source')}")
    say(f"{BOLD}Rules (kernel, gateway){END}")
    for k in [k for k in kernel_rules() if k["comment"] and not str(k["comment"]).startswith("cs-")]:
        say(f"  {k['comment']}  {k['chain']}  {' '.join(k['match'])}  {k['verdict']}  packets={k['packets']}")
    return 0


def current_approval(s: Session, a) -> str:
    aid = getattr(a, "id", None) or load_state().get("approval")
    if not aid:
        pa = pending_for(s, ATTACKER_IP)
        aid = pa and pa["id"]
    if not aid:
        raise StepFailed("no approval to act on. Run make live-attack first")
    return aid


def step_approve(a) -> int:
    say(f"{BOLD}Human approval{END}")
    s = Session.load()
    aid = current_approval(s, a)
    pend = {p["id"]: p for p in s.get("/approvals")}
    if aid not in pend:
        raise StepFailed(f"{aid} is not pending (already decided or expired). See make live-status")
    p = pend[aid]
    say(f"  {aid}: {p['action']} for {p['event'].get('src_ip')} ({p['event'].get('label')}, from "
        f"{p['event'].get('origin', 'detection')}), playbook {p['playbook']}, rule lifetime {p['params'].get('ttl')} s")
    status, out = s.post(f"/approvals/{aid}/approve")
    check(status == 200, f"approved by {s.user}", f"approval refused ({status}): {out}")
    say(f"     result: {out.get('status')} / {out.get('outcome')}: {out.get('result')}")
    check(out.get("status") == "executed" and out.get("outcome") == "ok",
          "CogniSecure reports the rule as enforced", f"the response did not complete: {out}")
    rid = attacker_rule(s)
    save_state(approval=aid, rule=rid)
    return verify_block(s, rid)


def verify_block(s: Session, rid: str | None) -> int:
    say(f"{BOLD}Verify enforcement (kernel and packets, not the API){END}")
    check(bool(rid), f"API rule {rid} blocks {ATTACKER_IP}", "the API has no block rule for the attacker")
    mine = [k for k in kernel_rules() if k["comment"] == rid]
    check(bool(mine) and all(k["verdict"] == "drop" and f"saddr {ATTACKER_IP}" in k["match"] for k in mine),
          f"kernel readback: {len(mine)} nftables rule(s) with comment {rid}, ip saddr {ATTACKER_IP} drop",
          f"the kernel has no drop rule {rid} for {ATTACKER_IP}: {mine}")
    for line in kernel_text(rid):
        say(f"     nft> {line}")
    before = sum(k["packets"] for k in mine)
    p = probe(ATTACKER, timeout=3)
    check(not p["ok"], f"attacker {ATTACKER_IP} -> target: {p['detail']}", f"the attacker still reached the target: {p['detail']}")
    after = sum(k["packets"] for k in kernel_rules() if k["comment"] == rid)
    check(after > before, f"the kernel rule's counter rose by {after - before} packet(s) during that attempt",
          "the kernel rule did not count the attacker's packets")
    c = probe(CLIENT)
    check(c["ok"], f"client {CLIENT_IP} -> target still works: {c['detail']}", f"the client was affected: {c['detail']}")
    return 0


def step_verify_block(a) -> int:
    s = Session.load()
    rid = attacker_rule(s)          # the rule as it is now, however it was approved (console or terminal)
    save_state(rule=rid)
    return verify_block(s, rid)


def attacker_rule(s: Session) -> str | None:
    return next((r["rule_id"] for r in s.get("/rules") if r.get("src_ip") == ATTACKER_IP and r["action"] == "BLOCK"), None)


def step_undo(a) -> int:
    say(f"{BOLD}Undo the approved response{END}")
    s = Session.load()
    st = load_state()
    aid = getattr(a, "id", None) or st.get("approval")
    if not aid:
        raise StepFailed("no approved response to undo. Run make live-approve first")
    left = st.get("scan_ended", 0) + SCAN_WINDOW_S + 2 - time.time()
    if left > 0:        # otherwise the next normal connection meets the scan's own evidence
        info(f"waiting {left:.0f} s for the scan's evidence ({SCAN_WINDOW_S} s window) to expire")
        time.sleep(left)
    rid = attacker_rule(s) or st.get("rule")
    status, out = s.post(f"/soar/rollback/{aid}")
    check(status == 200, f"rollback requested by {s.user}", f"rollback refused ({status}): {out}")
    say(f"     result: {out.get('status')}, {out.get('rules_removed')} rule(s) removed, failed: {out.get('failed')}")
    check(out.get("status") == "undone" and out.get("rules_removed", 0) >= 1 and not out.get("failed"),
          "CogniSecure reports the rule removed (only after the kernel confirmed it)", f"undo did not complete: {out}")
    return verify_recovery(s, rid)


def verify_recovery(s: Session, rid: str | None) -> int:
    say(f"{BOLD}Verify recovery{END}")
    left = kernel_rules_for(ATTACKER_IP)
    check(not left and not any(k["comment"] == rid for k in kernel_rules()),
          f"kernel readback: no rule for {ATTACKER_IP}" + (f" and no rule {rid}" if rid else ""),
          f"a kernel rule is still present: {left}")
    check(not any(r.get("src_ip") == ATTACKER_IP for r in s.get("/rules")), "the API lists no rule for the attacker")
    wait(lambda: probe(ATTACKER)["ok"], 6, 1)
    p = probe(ATTACKER)
    check(p["ok"], f"attacker {ATTACKER_IP} can connect again: {p['detail']}", f"the attacker still cannot connect: {p['detail']}")
    c = probe(CLIENT)
    check(c["ok"], f"client {CLIENT_IP} still works: {c['detail']}", f"the client cannot connect: {c['detail']}")
    return 0


def step_verify_recovery(a) -> int:
    return verify_recovery(Session.load(), load_state().get("rule"))


def step_audit(a) -> int:
    say(f"{BOLD}Audit trail{END}")
    s = Session.load()
    st = load_state()
    since = st.get("attack_started", time.time() - 3600) - 5
    v = s.get("/audit/verify")
    check(v.get("valid") and v.get("keyed"), f"audit chain verifies: {v.get('records_checked')} records, keyed "
          f"(HMAC), {v.get('files', 1)} file(s)", f"audit verification failed: {v}")
    recs = s.get("/audit?limit=1000")
    recs = recs.get("records", recs) if isinstance(recs, dict) else recs
    rows = sorted((r for r in recs if r.get("ts", 0) >= since), key=lambda r: r.get("ts", 0))
    want = {"detection": False, "approval": False, "undo": False}
    for r in rows:
        text = f"{r.get('label') or r.get('action')}  {r.get('enforcement', '')}  {r.get('rationale', '')}"
        hit = None
        if r.get("src_ip") == ATTACKER_IP and r.get("type") == "flow" and r.get("label") not in ("RULE_MATCH",):
            hit = "detection"
        elif r.get("action") == "APPROVAL_APPROVE" and st.get("approval") and st["approval"] in str(r):
            hit = "approval"
        elif r.get("action") == "SOAR_ROLLBACK" and st.get("approval") and st["approval"] in str(r):
            hit = "undo"
        if hit or r.get("action") in ("LOGIN", "SAFETY_MODE"):
            if hit:
                want[hit] = True
            say(f"  {time.strftime('%H:%M:%S', time.localtime(r.get('ts', 0)))}  {r.get('by', r.get('src_ip', '')):<14} "
                f"{text[:120]}")
    check(want["detection"], "the detection is in the audit log", "no audit record of the detection")
    if st.get("approval"):
        check(want["approval"], f"the approval of {st['approval']} is in the audit log", "no audit record of the approval")
    if st.get("rule") and a.require_undo:
        check(want["undo"], "the undo is in the audit log", "no audit record of the undo")
    r = run([*COMPOSE, "exec", "-T", "gateway", "python", "-m", "ngfw.cli", "audit-verify", "--env", ENV])
    check(r.returncode == 0, "independent check in the gateway: " + (r.stdout.strip().splitlines() or ["ok"])[-1],
          f"ngfw.cli audit-verify failed: {(r.stdout + r.stderr).strip()[-400:]}")
    return 0


def step_down(a) -> int:
    r = run([*COMPOSE, "down", "--remove-orphans"], timeout=180)
    check(r.returncode == 0, "lab stopped (its data volume is kept; make live-clean removes it)",
          f"docker compose down failed: {r.stderr[-600:]}")
    leftover = run(["docker", "ps", "-a", "--filter", "name=cslive-", "--format", "{{.Names}}"]).stdout.split()
    check(not leftover, "no lab containers are left", f"containers left: {leftover}")
    return 0


def step_clean(a) -> int:
    r = run([*COMPOSE, "down", "-v", "--remove-orphans"], timeout=180)
    check(r.returncode == 0, "lab containers, networks and volumes removed (configuration, users, audit log)",
          f"docker compose down -v failed: {r.stderr[-600:]}")
    for f in (SESSION, CA, STATE):
        if os.path.exists(f):
            os.remove(f)
    ok("this terminal's saved session and demo state removed")
    leftover = run(["docker", "ps", "-a", "--filter", "name=cslive-", "--format", "{{.Names}}"]).stdout.split()
    nets = [n for n in run(["docker", "network", "ls", "--format", "{{.Name}}"]).stdout.split() if n.startswith("cslive_")]
    vols = [v for v in run(["docker", "volume", "ls", "--format", "{{.Name}}"]).stdout.split() if v.startswith("cslive_")]
    check(not leftover and not nets and not vols, "nothing from the lab is left in Docker",
          f"left: containers {leftover}, networks {nets}, volumes {vols}")
    info(f"the image {IMAGE} is kept; remove it with: docker image rm {IMAGE}")
    return 0


STEPS = {"up": step_up, "health": step_health, "login": step_login, "normal": step_normal, "attack": step_attack,
         "status": step_status, "approve": step_approve, "verify-block": step_verify_block, "undo": step_undo,
         "verify-recovery": step_verify_recovery, "audit": step_audit, "down": step_down, "clean": step_clean}


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("step", choices=list(STEPS))
    ap.add_argument("--skip-build", action="store_true", help="up: use the existing image")
    ap.add_argument("--admin", help="up: administrator name on first start (default admin)")
    ap.add_argument("--password-from-env", action="store_true",
                    help="up: read the first administrator password from CS_ADMIN_PASSWORD (for automation)")
    ap.add_argument("--user", help="login: user name")
    ap.add_argument("--id", help="approve/undo: approval id (default: the one from the last attack)")
    ap.add_argument("--count", type=int, default=20, help="normal: number of requests")
    ap.add_argument("--ports", default="1-200", help="attack: port range")
    ap.add_argument("--rate", type=float, default=50, help="attack: attempts per second (at most 200)")
    ap.add_argument("--require-undo", action="store_true", help="audit: the undo must be recorded too")
    a = ap.parse_args(argv)
    try:
        return STEPS[a.step](a)
    except StepFailed as e:
        say(f"\n{RED}STOPPED:{END} {e}")
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
