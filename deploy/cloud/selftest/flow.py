"""Runs INSIDE the simulated VM: the demonstration sequence against CogniSecure on 127.0.0.1:8000.
The client is the namespace "mac", reaching the private target only through WireGuard. Every
enforcement claim is checked in the kernel (nft), by real connections and by the target's own log.
Reads the analyst password from standard input. Exit code 0 only if every check passed.
"""
import json, subprocess, sys, time, urllib.request, urllib.error
API = "http://127.0.0.1:8000"
MAC, TGT = "10.66.0.2", "10.88.0.2"
PW = sys.stdin.readline().strip()
res = {}
def sh(cmd): return subprocess.run(cmd, shell=True, capture_output=True, text=True)
def mac(args): r = sh(f"ip netns exec mac python3 /src/trafficgen.py {args}"); return r.returncode, [json.loads(l) for l in r.stdout.splitlines() if l.startswith("{")]
def call(m, p, body=None, tok=None):
    h = {"Content-Type": "application/json", **({"Authorization": "Bearer " + tok} if tok else {})}
    req = urllib.request.Request(API + p, json.dumps(body).encode() if body is not None else None, h, method=m)
    try:
        with urllib.request.urlopen(req, timeout=20) as r: return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e: return e.code, None
def kernel():
    out = json.loads(sh("nft -j list table inet cognisecure").stdout)["nftables"]
    return [r["rule"] for r in out if "rule" in r and r["rule"].get("comment", "").startswith("r-")]
def pk(rid): return sum(e["counter"]["packets"] for r in kernel() if r["comment"] == rid for e in r["expr"] if isinstance(e.get("counter"), dict))
def target_log(since): return sum(1 for l in open("/tmp/target.log") if l.startswith("{") and json.loads(l)["client"] == MAC and json.loads(l)["ts"] >= since)
def wait(f, s):
    end = time.time() + s
    while time.time() < end:
        v = f()
        if v: return v
        time.sleep(1)
def ok(c, m):
    print(("PASS  " if c else "FAIL  ") + m, flush=True)
    if not c: sys.exit(1)
st, b = call("POST", "/api/v1/auth/token", {"username": "flow-analyst", "password": PW}); ok(st == 200, "analyst signed in")
T = b["access_token"]
st, _ = call("GET", "/api/v1/rules"); ok(st == 401, "API refuses requests without a sign-in")
st, _ = call("POST", "/api/v1/safety/mode?mode=autonomous", {}, T); ok(st == 403, "analyst cannot change the automation mode")
s = call("GET", "/api/v1/summary", tok=T)[1]; ok(s["safety_mode"] == "supervised" and not s["ml_enforcement"], f"mode {s['safety_mode']}, AI enforcement {s['ml_enforcement']}")
t0 = time.time(); rc, out = mac("normal --dst 10.88.0.2 --count 20 --rate 4"); ok(rc == 0 and out[-1]["succeeded"] == 20, f"normal traffic over WireGuard: {out[-1]}")
ok(target_log(t0) >= 20, f"target logged {target_log(t0)} requests from {MAC}")
r = sh("ip netns exec mac curl -s -o /dev/null -w %{http_code} -m 8 https://www.wikipedia.org/"); ok(r.stdout in ("200", "301", "302"), f"VPN client -> internet through NAT: HTTP {r.stdout}")
fl = wait(lambda: [x for x in call("GET", "/api/v1/sensors", tok=T)[1] if x["stats"].get("flows_sent", 0) >= 10], 40); ok(bool(fl), f"inline sensor reported flows: {fl and fl[0]['stats'].get('flows_sent')} (packets {fl and fl[0]['stats'].get('packets')})")
ok(wait(lambda: any(h["ip"] == MAC for h in call("GET", "/api/v1/hosts", tok=T)[1]), 20), f"{MAC} in the device list")
t1 = time.time(); rc, out = mac("scan --dst 10.88.0.2 --ports 1-200 --rate 40"); ok(rc == 0, f"scan over WireGuard: {out[-1]}")
pa = wait(lambda: next((p for p in call("GET", "/api/v1/approvals", tok=T)[1] if p["event"]["src_ip"] == MAC), None), 40); ok(bool(pa), f"approval request {pa and pa['id']}: {pa and pa['action']} {pa and pa['playbook']} ({round(pa['proposed_at'] - t1, 1) if pa else '?'} s after the scan began)")
ev = wait(lambda: [e for e in call("GET", "/api/v1/events?limit=2000&only_threats=true", tok=T)[1] if e.get("src_ip") == MAC and e.get("enforcement") == "awaiting_approval"], 30); ok(bool(ev), f"detection: {ev and ev[-1]['label']} / {ev and ev[-1]['detector']}: {ev and ev[-1]['rationale']}")
ok(not kernel(), "before approval: no kernel rule"); rc, out = mac("probe --dst 10.88.0.2"); ok(rc == 0, f"before approval the client still connects: {out[-1]['detail']}")
st, a = call("POST", f"/api/v1/approvals/{pa['id']}/approve", {}, T); ok(st == 200 and a["outcome"] == "ok", f"approved: {a and a['result']}")
rid = next(r["rule_id"] for r in call("GET", "/api/v1/rules", tok=T)[1] if r.get("src_ip") == MAC)
print("      nft>", [l.strip() for l in sh("nft -a list table inet cognisecure").stdout.splitlines() if rid in l])
ok(any(r["comment"] == rid for r in kernel()), f"kernel readback: rule {rid} present")
b0 = pk(rid); t2 = time.time(); rc, out = mac("probe --dst 10.88.0.2 --timeout 3"); ok(rc != 0, f"blocked client -> target: {out[-1]['detail']}")
ok(pk(rid) > b0, f"kernel counter rose by {pk(rid) - b0}"); time.sleep(1); ok(target_log(t2) == 0, "target received nothing from the blocked client")
r = sh("ip netns exec mac curl -s -o /dev/null -w %{http_code} -m 5 https://www.wikipedia.org/"); print(f"      blocked client -> internet: {r.stdout or 'no answer'} (the block covers all its forwarded traffic)")
st, u = call("POST", f"/api/v1/soar/rollback/{pa['id']}", {}, T); ok(st == 200 and u["status"] == "undone", f"undo: {u}")
ok(not kernel(), "kernel readback: rule removed"); t3 = time.time()
rc, out = mac("probe --dst 10.88.0.2"); ok(rc == 0, f"client reconnects: {out[-1]['detail']}"); ok(target_log(t3) >= 1, "target logged the request again")
v = call("GET", "/api/v1/audit/verify", tok=T)[1]; ok(v["valid"] and v["keyed"], f"audit chain valid ({v['records_checked']} records)")
recs = call("GET", "/api/v1/audit?limit=1000", tok=T)[1]
kinds = {("detect" if r.get("src_ip") == MAC and r.get("enforcement") == "awaiting_approval" else r.get("action")) for r in recs if r.get("ts", 0) >= t1 - 5 and (pa["id"] in json.dumps(r) or r.get("src_ip") == MAC)}
ok({"detect", "APPROVAL_APPROVE", "SOAR_ROLLBACK"} <= kinds, f"audit has detection, approval, undo")
# the console (gateway input) stays reachable while the client is blocked
sh("(python3 -m http.server 8443 --bind 10.66.0.1 >/dev/null 2>&1 &)"); time.sleep(1)
console = lambda: sh("ip netns exec mac curl -s -o /dev/null -w %{http_code} -m 3 http://10.66.0.1:8443/").stdout
mac("scan --dst 10.88.0.2 --ports 300-500 --rate 40")
pa2 = wait(lambda: next((p for p in call("GET", "/api/v1/approvals", tok=T)[1] if p["event"]["src_ip"] == MAC), None), 40)
ok(bool(pa2) and call("POST", "/api/v1/approvals/" + pa2["id"] + "/approve", {}, T)[0] == 200, "second scan approved")
rc, _ = mac("probe --dst 10.88.0.2 --timeout 2"); ok(rc != 0, "client blocked again")
ok(console() == "200", "while blocked, the client still reaches the console port on 10.66.0.1 (input is never blocked)")
ok(call("POST", "/api/v1/soar/rollback/" + pa2["id"], {}, T)[1]["status"] == "undone", "second block undone")
print("ALL PASSED")
