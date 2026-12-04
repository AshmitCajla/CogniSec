"""CogniSecure cloud gateway demonstration, run on the Mac while it is connected to the WireGuard VPN.

    scripts/cloud-demo.sh preflight | login | normal | attack | approve | verify-block | undo |
                          verify-recovery | audit | all

    CS_CLOUD_HOST=ubuntu@<public-ip>   SSH address of the VM (or --host)
    CS_CLOUD_KEY=~/.ssh/<key>          SSH key, if not the default

The Mac is the real client: its own traffic goes through WireGuard to the gateway, where CogniSecure
inspects it inline and the kernel enforces what a person approves. Each step checks real state:

  * VPN: the route to the lab goes through a utun interface, and the public egress address is the VM's.
  * Enforcement: the rule is read back from the VM's kernel over SSH (nft), its packet counter must
    rise, the Mac's own request must fail, and the target's request log must show nothing arrived.
  * Recovery: the rule is gone from the kernel and the Mac's request works again.

`attack` sends a bounded TCP scan to the private target 10.88.0.2 only, and asks you to type "yes"
first. Session, CA and demo state are kept in ~/CogniSecure-cloud (mode 700). Passwords and codes
are never written down.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GEN = os.path.join(ROOT, "deploy", "cloud", "trafficgen.py")
# CS_DEMO_HOME keeps a second gateway's session, CA and state apart (the offline one: ~/CogniSecure-local).
HOME = os.path.expanduser(os.getenv("CS_DEMO_HOME") or "~/CogniSecure-cloud")
# CS_TUNNEL=lab-only: the Mac routes only 10.66.0.1/32 and 10.88.0.0/24 through the gateway (offline demo).
LAB_ONLY = os.getenv("CS_TUNNEL") == "lab-only"
SESSION, CA, STATE = (os.path.join(HOME, n) for n in ("session.json", "console-root.crt", "demo-state.json"))
BASE = "https://10.66.0.1:8443"
TARGET, PORT, MAC_IP, PHONE_IP = "10.88.0.2", 8080, "10.66.0.2", "10.66.0.3"
G, R, B, D, E = ("\033[32m", "\033[31m", "\033[1m", "\033[2m", "\033[0m") if sys.stdout.isatty() else ("",) * 5
EVIDENCE: dict = {}


class Failed(Exception):
    pass


def say(m=""):
    print(m, flush=True)


def check(cond, good, bad=None):
    say(f"  {G}PASS{E}  {good}" if cond else f"  {R}FAIL{E}  {bad or good}")
    if not cond:
        raise Failed(bad or good)


def run(cmd, timeout=60, stdin=None):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=stdin)


def private_write(path, data):
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(data)


def state(**kw):
    try:
        with open(STATE) as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    if kw:
        d.update(kw)
        private_write(STATE, json.dumps(d, indent=1))
    return d


# ------------------------------------------------------------------ the VM, over SSH
class VM:
    def __init__(self, host, key):
        if not host:
            raise Failed("set CS_CLOUD_HOST=ubuntu@<public-ip> (or --host)")
        self.host, self.ip = host, host.split("@")[-1]
        self.base = ["ssh", *(["-i", os.path.expanduser(key)] if key else []), "-o", "ConnectTimeout=10",
                     "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3", "-o", "BatchMode=yes", host]

    def sudo(self, cmd, timeout=60, tries=3):
        """Read-only checks over SSH. A slow or lossy link (a phone hotspot) can stall one connection,
        so each is retried; a command that fails for real is reported, never hidden."""
        for i in range(tries):
            try:
                r = run([*self.base, "sudo " + cmd], timeout=timeout)
            except subprocess.TimeoutExpired:
                if i == tries - 1:
                    raise Failed(f"SSH to {self.host} timed out {tries} times running: {cmd[:60]}") from None
                say(f"     {D}SSH stalled; trying again{E}")
                continue
            if r.returncode == 255 and i < tries - 1:
                time.sleep(2)
                continue
            if r.returncode == 255:
                raise Failed(f"SSH to {self.host} failed: {r.stderr.strip()}")
            return r

    def kernel_rules(self):
        r = self.sudo("nft -j list table inet cognisecure")
        if r.returncode:
            raise Failed(f"could not read the VM's nftables state: {r.stderr.strip()}")
        out = []
        for item in json.loads(r.stdout)["nftables"]:
            rule = item.get("rule")
            if not rule or str(rule.get("comment", "")).startswith("cs-") or not rule.get("comment"):
                continue
            match, verdict, packets = [], None, 0
            for e in rule["expr"]:
                m = e.get("match")
                if m and isinstance(m.get("right"), str):
                    match.append(f"{m['left'].get('payload', {}).get('field')} {m['right']}")
                verdict = "drop" if "drop" in e else verdict
                if isinstance(e.get("counter"), dict):
                    packets += e["counter"]["packets"]
            out.append({"comment": rule["comment"], "chain": rule["chain"], "match": match, "verdict": verdict,
                        "packets": packets})
        return out

    def nft_lines(self, rid):
        return [ln.strip() for ln in self.sudo("nft -a list table inet cognisecure").stdout.splitlines() if rid in ln]

    def target_requests(self, since, client):
        r = self.sudo(f"journalctl -u cs-lab-target -o cat --since @{int(since)} --no-pager")
        n = 0
        for ln in r.stdout.splitlines():
            try:
                rec = json.loads(ln)
            except ValueError:
                continue
            n += rec.get("client") == client and rec.get("ts", 0) >= since
        return n


# ------------------------------------------------------------------ the API, over the VPN
def tls(vm):
    if not os.path.exists(CA):
        r = vm.sudo("cat /var/lib/cognisecure-caddy/caddy/pki/authorities/local/root.crt")
        if "BEGIN CERTIFICATE" not in r.stdout:
            raise Failed("could not fetch the console's certificate authority from the VM")
        private_write(CA, r.stdout)
    return ssl.create_default_context(cafile=CA)


def api(vm, method, path, body=None, token=None):
    h = {"Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})}
    req = urllib.request.Request(BASE + path, json.dumps(body).encode() if body is not None else None, h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20, context=tls(vm)) as r:
            raw = r.read()
            return r.status, json.loads(raw) if raw[:1] in (b"{", b"[") else raw.decode(), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw), {k.lower(): v for k, v in e.headers.items()}
        except ValueError:
            return e.code, raw.decode(errors="replace"), {k.lower(): v for k, v in e.headers.items()}
    except OSError as e:
        return 0, str(e), {}


class Session:
    def __init__(self, vm):
        try:
            with open(SESSION) as f:
                d = json.load(f)
        except (OSError, ValueError):
            raise Failed("not signed in: scripts/cloud-demo.sh login") from None
        self.vm, self.token, self.user = vm, d["token"], d["user"]
        st, me, _ = api(vm, "GET", "/api/v1/auth/me", token=self.token)
        if st != 200:
            raise Failed("the session expired: scripts/cloud-demo.sh login")

    def get(self, path):
        st, body, _ = api(self.vm, "GET", "/api/v1" + path, token=self.token)
        if st != 200:
            raise Failed(f"GET {path}: {st} {body}")
        return body

    def post(self, path):
        st, body, _ = api(self.vm, "POST", "/api/v1" + path, {}, token=self.token)
        return st, body

    def delete(self, path):
        st, body, _ = api(self.vm, "DELETE", "/api/v1" + path, None, token=self.token)
        return st, body


# ------------------------------------------------------------------ traffic from this Mac
def gen(*args, timeout=90):
    r = run([sys.executable, GEN, *args], timeout=timeout)
    lines = [json.loads(ln) for ln in r.stdout.splitlines() if ln.startswith("{")]
    return r.returncode, (lines[-1] if lines else {}), r.stdout + r.stderr


def probe(timeout=3):
    rc, res, text = gen("probe", "--dst", TARGET, "--timeout", str(timeout))
    return rc == 0, res.get("detail", text.strip()[-200:])


def wait(fn, seconds, every=1.0):
    end = time.time() + seconds
    while True:
        v = fn()
        if v or time.time() > end:
            return v
        time.sleep(every)


def mac_rules(vm):
    return [k for k in vm.kernel_rules() if f"saddr {MAC_IP}" in k["match"]]


# ------------------------------------------------------------------ steps
def preflight(vm, a):
    say(f"{B}Preflight: is this Mac really on the VPN?{E}")
    r = run(["route", "-n", "get", TARGET])
    iface = next((ln.split()[-1] for ln in r.stdout.splitlines() if "interface:" in ln), "")
    check(iface.startswith("utun"), f"route to {TARGET} uses {iface} (the WireGuard tunnel)",
          f"route to {TARGET} uses {iface or 'nothing'}: connect the WireGuard tunnel first")
    r = run(["route", "-n", "get", "default"])
    dflt = next((ln.split()[-1] for ln in r.stdout.splitlines() if "interface:" in ln), "")
    say(f"     default route interface: {dflt}")
    if LAB_ONLY:
        # Only the gateway and the lab go through the tunnel, by design; internet traffic (if any) does not.
        egress = "lab-only tunnel"
        check(dflt != iface, f"lab-only tunnel: only 10.66.0.1 and 10.88.0.0/24 go through {iface}; "
              f"the default route stays on {dflt or 'none'} (egress check does not apply)",
              f"the default route uses the tunnel ({dflt}), but CS_TUNNEL=lab-only")
    else:
        r = run(["curl", "-4", "-s", "-m", "8", "https://checkip.amazonaws.com"])
        egress = r.stdout.strip()
        check(egress == vm.ip, f"public IPv4 egress is the VM's address ({egress})",
              f"public IPv4 egress is {egress or 'unknown'}, not the VM's {vm.ip}: traffic is not going through the gateway")
    ok, detail = probe()
    check(ok, f"private target http://{TARGET}:{PORT} reached through the gateway ({detail})", f"target: {detail}")
    peers = vm.sudo("wg show wg0 dump").stdout.splitlines()[1:]
    now = time.time()
    hs = {p.split()[3]: now - int(p.split()[4]) for p in peers if int(p.split()[4]) > 0}
    check(f"{MAC_IP}/32" in hs and hs[f"{MAC_IP}/32"] < 180,
          f"the VM sees this Mac as peer {MAC_IP} (handshake {hs.get(MAC_IP + '/32', 0):.0f} s ago)",
          f"the VM has no recent handshake from {MAC_IP}")
    EVIDENCE["preflight"] = {"tunnel": "lab-only" if LAB_ONLY else "full", "tunnel_iface": iface, "egress": egress, "vm": vm.ip, "peers": {k: round(v) for k, v in hs.items()}}


def login(vm, a):
    user = a.user or input("User name: ").strip()
    pw = getpass.getpass("Password (not shown): ")
    st, body, h = api(vm, "POST", "/api/v1/auth/token", {"username": user, "password": pw})
    if st == 401 and h.get("x-mfa-required") == "1":
        code = input("Code from your authenticator app: ").strip()
        st, body, h = api(vm, "POST", "/api/v1/auth/token", {"username": user, "password": pw, "code": code})
    pw = None
    check(st == 200, f"signed in as {user}", f"sign-in refused ({st}): {body}")
    st, me, _ = api(vm, "GET", "/api/v1/auth/me", token=body["access_token"])
    check(not me.get("must_set_up_mfa"), "two-step sign-in is set up",
          "set up two-step sign-in in the console first (https://10.66.0.1:8443)")
    private_write(SESSION, json.dumps({"token": body["access_token"], "user": user}))


def normal(vm, a):
    say(f"{B}Normal traffic from this Mac{E}")
    s = Session(vm)
    # count the sensor's flows before sending: with a lab-only tunnel nothing else crosses the gateway
    # afterwards, so a count taken after the requests can miss flows that were already reported
    before = sum(int(x.get("stats", {}).get("flows_sent", 0)) for x in s.get("/sensors"))
    since = time.time()
    rc, res, text = gen("normal", "--dst", TARGET, "--count", "20", "--rate", "4")
    check(rc == 0, f"{res.get('succeeded')}/{res.get('requests')} requests ({res.get('GET')} GET, {res.get('POST')} POST) "
          "to the private target succeeded", f"normal traffic failed: {res or text}")
    got = wait(lambda: vm.target_requests(since - 1, MAC_IP) >= 20, 10)
    check(bool(got), f"the target logged {vm.target_requests(since - 1, MAC_IP)} requests from {MAC_IP}",
          "the target did not log the Mac's requests")
    if LAB_ONLY:
        say(f"     {D}lab-only tunnel: public HTTPS and DNS do not cross the gateway, so they are not checked{E}")
    else:
        r = run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code} %{time_total}", "-m", "10", "https://www.wikipedia.org/"])
        check(r.stdout.startswith(("200", "301", "302")), f"HTTPS to a public site through the tunnel: {r.stdout}",
              f"HTTPS through the tunnel failed: {r.stdout} {r.stderr}")
        r = run(["dscacheutil", "-q", "host", "-a", "name", "example.com"])
        check("ip_address" in r.stdout, "DNS lookup works through the tunnel", "DNS lookup failed")
    after = wait(lambda: sum(int(x.get("stats", {}).get("flows_sent", 0)) for x in s.get("/sensors")) > before, 40, 3)
    check(bool(after), "the inline sensor on the gateway reported flows (packets observed)",
          "the sensor reported no new flows")
    hosts = {h["ip"] for h in s.get("/hosts")}
    check(MAC_IP in hosts, f"{MAC_IP} (this Mac) is in the console's device list", "this Mac is not in the device list")
    EVIDENCE["normal"] = res


def attack(vm, a):
    say(f"{B}Controlled test: TCP connect scan from this Mac to the private target{E}")
    say(f"  destination {TARGET} (private lab only), ports {a.ports}, {a.rate}/s, stops after 30 s at most")
    if not a.yes and input('  Type "yes" to send it: ').strip() != "yes":
        raise Failed("not confirmed; nothing was sent")
    s = Session(vm)
    started = time.time()
    rc, res, text = gen("scan", "--dst", TARGET, "--ports", a.ports, "--rate", str(a.rate), "--seconds", "30")
    check(rc == 0 and res.get("attempts"), f"{res.get('attempts')} attempts ({res.get('refused')} refused, {res.get('open')} open)",
          f"scan failed: {text[-300:]}")
    def fresh():
        # Only a request raised by this scan: newer than the scan, from this Mac, about the lab target.
        # Requests are merged per action and source for an hour, so an older one would hide this scan.
        def about_scan(p):
            if p.get("proposed_at", 0) >= started - 5:
                return p["event"].get("dst_ip") in (TARGET, None, "")
            le = p.get("latest_event") or {}      # an older request that absorbed this scan (newer servers)
            return (p.get("last_seen") or 0) >= started - 5 and le.get("dst_ip") in (TARGET, None, "")
        mine = [p for p in s.get("/approvals") if p["event"].get("src_ip") == MAC_IP and about_scan(p)]
        return next((p for p in mine if p["action"] == "block_source"), mine[0] if mine else None)
    stale = [p["id"] for p in s.get("/approvals") if p["event"].get("src_ip") == MAC_IP and p.get("proposed_at", 0) < started - 5]
    pa = wait(fresh, 40)
    check(bool(pa), f"approval request {pa and pa['id']}: {pa and pa['action']} for {MAC_IP} (playbook {pa and pa['playbook']}, "
          f"{pa and pa['event'].get('label')} -> {pa and pa['event'].get('dst_ip')})",
          "no new approval request for this scan within 40 s"
          + (f"; older pending requests for {MAC_IP} ({', '.join(stale)}) absorb new ones for an hour: "
             "reject them in the console (Response, Approvals) and run attack again" if stale else ""))
    ev = [e for e in s.get("/events?limit=2000&only_threats=true") if e.get("src_ip") == MAC_IP
          and e.get("ts", 0) >= started - 5 and e.get("enforcement") == "awaiting_approval"]
    check(bool(ev), f"detection: {ev and ev[-1].get('label')} - {ev and ev[-1].get('rationale')}", "no detection event")
    check(not mac_rules(vm), "nothing blocked yet: no kernel rule for this Mac", "a rule exists before approval")
    ok, detail = probe()
    check(ok, f"before approval this Mac still reaches the target ({detail})", f"blocked before approval: {detail}")
    state(approval=pa["id"], started=started)
    EVIDENCE["attack"] = {"scan": res, "approval": pa, "detection": ev[-1]}
    say("  Review it in the console (Response, Approvals) and approve there, or: scripts/cloud-demo.sh approve")


def approve(vm, a):
    s = Session(vm)
    aid = state().get("approval")
    if not aid:
        raise Failed("no approval request: run attack first")
    if any(p["id"] == aid for p in s.get("/approvals")):
        st, out = s.post(f"/approvals/{aid}/approve")
        check(st == 200 and out.get("outcome") == "ok", f"approved by {s.user}: {out.get('result')}", f"{st} {out}")
    else:
        say(f"  {D}{aid} was already decided (perhaps in the console){E}")
    verify_block(vm, a)


def health(vm, a):
    say(f"{B}Gateway health (on the VM){E}")
    r = vm.sudo("bash /opt/cognisecure-cloud/cloud-gateway-verify.sh", timeout=120)
    fails = [ln.strip() for ln in r.stdout.splitlines() if ln.strip().startswith("FAIL")]
    for ln in r.stdout.splitlines():
        if any(k in ln for k in ("NFQUEUE bound", "CogniSecure container", "AI enforcement", "console closed",
                                 "target has no public", "peer mac", "peer phone")):
            say(f"     {ln.strip()}")
    check("RESULT: PASS" in r.stdout, "gateway checks: all passed", f"gateway checks failed: {fails}")
    EVIDENCE["health"] = r.stdout.splitlines()[-1:] + fails


def wait_approval(vm, a):
    """Waits for a person to approve the request in the console. It never approves anything itself."""
    s = Session(vm)
    aid = state().get("approval")
    if not aid:
        raise Failed("no approval request: run attack first")
    say(f"{B}Waiting for an analyst to approve {aid} in the console{E} (Response, Approvals; up to "
        f"{a.wait:.0f} s)")
    t0, last = time.time(), None
    while time.time() - t0 < a.wait:
        try:
            rec = next((p for p in s.get("/approvals?decided=true&limit=200") if p["id"] == aid), None)
        except Failed as e:                 # a slow or lossy link: keep waiting, but say so
            say(f"     {D}console did not answer ({str(e)[:80]}); trying again{E}")
            time.sleep(3)
            continue
        status = rec and rec.get("status")
        if status != last:
            say(f"     {aid}: {status}")
            last = status
        if status in ("approved", "executed"):
            check(True, f"approved by {rec.get('approver')} in the console: {rec.get('result')}")
            EVIDENCE["approval"] = rec
            return
        if status == "rejected":
            raise Failed(f"{aid} was rejected, so nothing is blocked")
        time.sleep(2)
    raise Failed(f"nobody approved {aid} within {a.wait:.0f} s")


def capture_during(vm, seconds=7):
    """tcpdump on both sides of the gateway, on the VM, while the caller sends its request."""
    out: dict = {}

    def go():
        cmd = (f"sh -c 'timeout {seconds} tcpdump -lnni wg0 -c 20 \"host {MAC_IP} and host {TARGET}\" 2>/dev/null "
               f"| sed s/^/wg0:/ & timeout {seconds} tcpdump -lnni cs-lab0 -c 20 \"tcp port {PORT}\" 2>/dev/null "
               f"| sed s/^/cs-lab0:/ ; wait'")
        out["lines"] = [ln for ln in vm.sudo(cmd, timeout=seconds + 20).stdout.splitlines()
                        if ln.split(":", 1)[-1].strip()]
    t = threading.Thread(target=go)
    t.start()
    time.sleep(2.0)
    return t, out


def verify_block(vm, a):
    say(f"{B}Verify enforcement: kernel, counter, this Mac, the target's log{E}")
    s = Session(vm)
    rule = next((r for r in s.get("/rules") if r.get("src_ip") == MAC_IP and r["action"] == "BLOCK"), None)
    check(bool(rule) and rule["enforcement"] == "enforced", f"API: rule {rule and rule['rule_id']} enforced", f"API rule: {rule}")
    rid = rule["rule_id"]
    mine = [k for k in vm.kernel_rules() if k["comment"] == rid]
    check(bool(mine) and all(k["verdict"] == "drop" for k in mine), f"VM kernel: {len(mine)} nftables drop rule(s) {rid}",
          f"no kernel drop rule {rid}")
    for ln in vm.nft_lines(rid):
        say(f"     nft> {ln}")
    before = sum(k["packets"] for k in mine)
    # Count the target's log from the VM's own clock, taken after the rule is enforced: a Mac-side time
    # minus a margin could include the pre-approval probe when approval comes within a second.
    t0 = float(vm.sudo("date +%s.%N").stdout.strip() or time.time())
    cap_thread, cap = capture_during(vm)
    ok, detail = probe(3)
    cap_thread.join()
    lines = cap.get("lines", [])
    for ln in lines[:6]:
        say(f"     {ln[:150]}")
    seen_wg = sum(ln.startswith("wg0:") for ln in lines)
    seen_lab = sum(ln.startswith("cs-lab0:") and f" {MAC_IP}." in ln for ln in lines)
    check(not ok, f"this Mac -> target: {detail}", f"this Mac still reached the target: {detail}")
    check(seen_wg > 0 and seen_lab == 0, f"packet capture: {seen_wg} packets from this Mac arrived on wg0, "
          f"0 reached the lab side (cs-lab0)", f"capture: wg0 {seen_wg}, lab side {seen_lab}")
    after = sum(k["packets"] for k in vm.kernel_rules() if k["comment"] == rid)
    check(after > before, f"kernel counter rose by {after - before} packets", "the rule's counter did not rise")
    time.sleep(1)
    n = vm.target_requests(t0, MAC_IP)
    check(n == 0, "the target's log shows no request from this Mac while blocked", f"the target logged {n} request(s)")
    r = vm.sudo(f"ip netns exec cslab curl -s -m 3 -o /dev/null -w %{{http_code}} http://{TARGET}:{PORT}/health")
    say(f"     target still serves others: local check from the lab answered {r.stdout or r.returncode}")
    c = run(["curl", "-sk", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}", f"{BASE}/healthz"])
    check(c.stdout.startswith("2"), f"while blocked, the console still answers this Mac (HTTP {c.stdout}): blocks "
          "act on forwarded traffic, never on the gateway itself", f"console unreachable while blocked: {c.stdout}")
    state(rule=rid)
    EVIDENCE["block"] = {"rule": rule, "kernel": mine, "nft": vm.nft_lines(rid), "counter_delta": after - before,
                         "mac_probe": detail, "target_requests_while_blocked": n, "capture": lines,
                         "console_while_blocked": c.stdout}


def undo(vm, a):
    s = Session(vm)
    st_ = state()
    st, out = s.post(f"/soar/rollback/{st_['approval']}")
    check(st == 200 and out.get("status") == "undone" and not out.get("failed"),
          f"undo by {s.user}: {out.get('rules_removed')} rule removed (kernel confirmed)", f"undo failed: {st} {out}")
    verify_recovery(vm, a)


def verify_recovery(vm, a):
    say(f"{B}Verify recovery{E}")
    rid = state().get("rule")
    check(not mac_rules(vm) and not any(k["comment"] == rid for k in vm.kernel_rules()),
          f"VM kernel: no rule for {MAC_IP}", "a kernel rule is still there")
    t0 = float(vm.sudo("date +%s.%N").stdout.strip() or time.time())   # the VM's clock, as in verify_block
    ok = wait(lambda: probe()[0], 6)
    ok, detail = probe()
    check(ok, f"this Mac reaches the target again ({detail})", f"still failing: {detail}")
    check(vm.target_requests(t0, MAC_IP) >= 1, "the target logged the Mac's request again", "nothing in the target's log")
    EVIDENCE["recovery"] = {"mac_probe": detail}


def audit(vm, a):
    s = Session(vm)
    st_ = state()
    v = s.get("/audit/verify")
    check(v.get("valid") and v.get("keyed"), f"audit chain valid and keyed ({v.get('records_checked')} records)", f"{v}")
    recs = sorted((r for r in s.get("/audit?limit=1000") if r.get("ts", 0) >= st_.get("started", 0) - 5),
                  key=lambda r: r.get("ts", 0))
    aid = st_.get("approval", "?")
    seq = [r for r in recs if (r.get("src_ip") == MAC_IP and r.get("enforcement") == "awaiting_approval")
           or (r.get("action") in ("APPROVAL_APPROVE", "SOAR_ROLLBACK") and aid in json.dumps(r))]
    for r in seq:
        say(f"     {time.strftime('%H:%M:%S', time.localtime(r['ts']))}  {r.get('action') or r.get('label')}  "
            f"{r.get('enforcement', '')}  {str(r.get('rationale', ''))[:100]}")
    kinds = {"detect" if r.get("src_ip") == MAC_IP else r["action"] for r in seq}
    check({"detect", "APPROVAL_APPROVE", "SOAR_ROLLBACK"} <= kinds, "detection, approval and undo are all in the audit log",
          f"missing from the audit log: {({'detect', 'APPROVAL_APPROVE', 'SOAR_ROLLBACK'} - kinds)}")
    EVIDENCE["audit"] = {"verify": v, "sequence": seq}


def ai_attack(vm, a):
    """The AI acting alone, inside its scope. The rules only alert on a UDP port scan; the model calls it
    a scan, and with NGFW_ML_ENFORCE=1 and NGFW_ML_ENFORCE_SCOPE=10.88.0.0/24, in autonomous mode, its
    playbook blocks the source with no person involved. Automation goes back to supervised afterwards."""
    say(f"{B}AI enforcement: autonomous mode, scoped to the private lab{E}")
    s = Session(vm)
    ai = s.get("/model/status")
    check(ai.get("enforcement_allowed") and ai.get("enforcement_scope"),
          f"the model may act alone only on traffic to {', '.join(ai.get('enforcement_scope') or [])}",
          "the gateway does not allow scoped AI enforcement (NGFW_ML_ENFORCE=1 and NGFW_ML_ENFORCE_SCOPE)")
    check(not mac_rules(vm), "no rule for this Mac before the test", "a rule for this Mac already exists: undo it first")
    st, out = s.post("/safety/mode?mode=autonomous")
    check(st == 200, "automation set to autonomous (AI may act inside its scope)", f"could not change the mode: {st} {out}")
    EVIDENCE["ai"] = {"scope": ai.get("enforcement_scope")}
    try:
        say(f"  destination {TARGET} only: empty UDP packets to 150 random ports, 15 a second")
        if not a.yes and input('  Type "yes" to send it: ').strip() != "yes":
            raise Failed("not confirmed; nothing was sent")
        started = time.time()
        rc, res, text = gen("udpscan", "--dst", TARGET, "--count", "150", "--rate", "15")
        check(rc == 0, f"{res.get('probes')} UDP probes sent", f"udpscan failed: {text[-200:]}")
        say("  waiting for the model to finish the flows and decide (up to 90 s)")
        rule = wait(lambda: next((r for r in s.get("/rules") if r.get("src_ip") == MAC_IP and r["action"] == "BLOCK"
                                  and r.get("created", 0) >= started - 5), None), 90, 3)
        check(bool(rule), f"rule {rule and rule['rule_id']} made by {rule and rule['source']} ({rule and rule['reason']}), "
              f"enforcement {rule and rule['enforcement']}", "no block within 90 s: the AI did not act")
        pas = [p for p in s.get("/approvals?decided=true&limit=200") if p.get("proposed_at", 0) >= started - 5
               and p["event"].get("src_ip") == MAC_IP and p.get("status") in ("approved", "executed")]
        check(not pas, "no person approved anything for this block", f"approvals were involved: {[p['id'] for p in pas]}")
        evs = [e for e in s.get("/events?limit=2000&only_threats=true") if e.get("src_ip") == MAC_IP
               and e.get("ts", 0) >= started - 5 and e.get("enforcement") == "enforced"]
        ai_ev = next((e for e in evs if str(e.get("rationale", "")).startswith("Flagged as")), None)
        check(bool(ai_ev), f"the AI's decision: {ai_ev and ai_ev.get('label')} (score "
              f"{ai_ev and round(float(ai_ev.get('threat_score') or 0), 3)}) - {ai_ev and str(ai_ev.get('rationale'))[:110]}",
              f"no enforced AI event; events: {[(e.get('label'), e.get('rationale', '')[:60]) for e in evs][:3]}")
        rid = rule["rule_id"]
        mine = [k for k in vm.kernel_rules() if k["comment"] == rid]
        check(bool(mine) and all(k["verdict"] == "drop" for k in mine), f"VM kernel: nftables drop rule {rid}", f"no kernel rule {rid}")
        for ln in vm.nft_lines(rid):
            say(f"     nft> {ln}")
        before = sum(k["packets"] for k in mine)
        ok, detail = probe(3)
        after = sum(k["packets"] for k in vm.kernel_rules() if k["comment"] == rid)
        check(not ok and after > before, f"this Mac -> target: {detail}; counter +{after - before}",
              f"not dropped: {detail}, counter +{after - before}")
        EVIDENCE["ai"].update({"rule": rule, "event": ai_ev, "kernel": mine, "nft": vm.nft_lines(rid),
                               "counter_delta": after - before, "probe": detail})
        incident = ai_ev.get("flow_id") or (ai_ev.get("playbook") or {}).get("run_id")
        st, out = s.post(f"/soar/rollback/{incident}") if incident else (0, {})
        if not (st == 200 and out.get("status") == "undone"):
            st, out = s.delete(f"/rules/{rid}")
        check(st == 200, f"undo: {out}", f"undo failed: {st} {out}")
        check(not any(k["comment"] == rid for k in vm.kernel_rules()), "VM kernel: rule removed", "rule still in the kernel")
        wait(lambda: probe()[0], 6)
        ok, detail = probe()
        check(ok, f"this Mac reaches the target again ({detail})", f"still failing: {detail}")
    finally:
        st, _ = s.post("/safety/mode?mode=supervised")
        say(f"  automation back to supervised: {'done' if st == 200 else f'FAILED ({st}) - set it in the console'}")
        if "started" in locals():
            tidy_after_ai(vm, s, started)


def tidy_after_ai(vm, s, started):
    """The scan's last flows can still be scored after the step: in supervised mode they become a new
    approval request for this Mac (and approving it would block the Mac again). Reject those, and undo
    any late rule, so the demo ends with the Mac unblocked. Nothing older than this step is touched."""
    time.sleep(8)
    try:
        late = [p for p in s.get("/approvals") if p.get("proposed_at", 0) >= started - 5
                and (p.get("event") or {}).get("src_ip") == MAC_IP]
        for p in late:
            st, _ = s.post(f"/approvals/{p['id']}/reject")
            say(f"  late approval request {p['id']} from the scan's last flows: {'rejected' if st == 200 else f'reject failed ({st})'}")
        for r in s.get("/rules"):
            if r.get("src_ip") == MAC_IP and r.get("action") == "BLOCK" and r.get("created", 0) >= started - 5:
                st, _ = s.delete(f"/rules/{r['rule_id']}")
                say(f"  late rule {r['rule_id']} for this Mac: {'removed' if st == 200 else f'remove failed ({st})'}")
    except Failed as e:
        say(f"  could not check for late approvals ({e}): look in Response, Approvals and reject any for {MAC_IP}")


STEPS = {"preflight": preflight, "ai-attack": ai_attack, "health": health, "login": login, "normal": normal, "attack": attack,
         "approve": approve, "wait-approval": wait_approval, "verify-block": verify_block, "undo": undo,
         "verify-recovery": verify_recovery, "audit": audit}
TEAM = ["preflight", "health", "normal", "attack", "wait-approval", "verify-block", "undo", "ai-attack", "audit"]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("step", choices=[*STEPS, "all", "team"])
    ap.add_argument("--host", default=os.getenv("CS_CLOUD_HOST"))
    ap.add_argument("--key", default=os.getenv("CS_CLOUD_KEY"))
    ap.add_argument("--user")
    ap.add_argument("--ports", default="1-200")
    ap.add_argument("--rate", type=float, default=40)
    ap.add_argument("--yes", action="store_true", help="attack: do not ask (only after checking the target)")
    ap.add_argument("--wait", type=float, default=600, help="wait-approval: seconds to wait for a person")
    ap.add_argument("--from", dest="start", choices=TEAM, help="team: start at this step (after a stop)")
    ap.add_argument("--approve-here", action="store_true",
                    help="team: the signed-in administrator approves from this terminal instead of the console")
    a = ap.parse_args()
    steps = (["preflight", "normal", "attack", "approve", "undo", "audit"] if a.step == "all"
             else TEAM[TEAM.index(a.start) if a.start else 0:] if a.step == "team" else [a.step])
    if a.approve_here:
        steps = ["approve" if x == "wait-approval" else x for x in steps if x != "verify-block" or "wait-approval" not in steps]
    result = "PASS"
    try:
        vm = VM(a.host, a.key)
        for st in steps:
            STEPS[st](vm, a)
    except Failed as e:
        say(f"\n{R}STOPPED:{E} {e}")
        result = "FAIL"
    if a.step in ("all", "team", "audit") or result == "FAIL":
        os.makedirs(os.path.join(HOME, "results"), mode=0o700, exist_ok=True)
        path = os.path.join(HOME, "results", time.strftime(f"{'team' if a.step == 'team' else 'cloud'}-demo-%Y%m%d-%H%M%S.json"))
        private_write(path, json.dumps({"result": result, "steps": steps, "time": time.time(), **EVIDENCE}, indent=1, default=str))
        say(f"evidence: {path}")
        say(f"\n{G if result == 'PASS' else R}{B}RESULT: {result}{E}")
    return 0 if result == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
