"""Automated end-to-end check of the CogniSecure live lab (lab/live/). Start the lab first: make live-up.

    python3 scripts/demo_e2e.py [--out FOLDER]

It runs the whole demonstration and checks the real result of every stage:

  isolation and health -> two-step sign-in and role checks -> normal traffic seen by the sensor ->
  bounded scan -> real detection -> approval request, nothing blocked yet -> human approval ->
  kernel readback -> attacker dropped, client unaffected -> undo -> kernel readback -> attacker
  reconnects -> audit chain and the full sequence in the audit log

No stage passes on an API status code alone: enforcement is read back from the gateway's kernel
and proven with real connections, and the audit log is verified cryptographically.

The script signs in as its own analyst account, ``e2e-runner``. Each run gives it a new random
password (sent to the gateway's CLI on standard input) and a new two-step secret, both kept only in
memory. It never prints them. Exit code 0 only if every stage passed. A JSON summary is written to
--out (default lab/live/.private/results/).
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scripts import live_demo as L          # noqa: E402
from ngfw.security.mfa import totp          # noqa: E402

USER = "e2e-runner"


class Run:
    def __init__(self):
        self.stages: list[dict] = []
        self.started = time.time()

    def stage(self, name: str, fn):
        L.say(f"\n{L.BOLD}== {name}{L.END}")
        t0 = time.time()
        rec = {"stage": name, "passed": False, "seconds": None, "evidence": {}}
        self.stages.append(rec)
        try:
            out = fn()
            rec["evidence"] = out or {}
            rec["passed"] = True
        except L.StepFailed as e:
            rec["error"] = str(e)
        except Exception as e:                  # a bug here is a failure, never a pass
            rec["error"] = f"{type(e).__name__}: {e}"
            traceback.print_exc()
        rec["seconds"] = round(time.time() - t0, 2)
        if not rec["passed"]:
            L.bad(f"stage failed: {rec['error']}")
        return rec["passed"]


def cli(cmd: str, *args: str, stdin: str | None = None):
    return L.run(["docker", "exec", "-i", L.GATEWAY, "python", "-m", "ngfw.cli", cmd, "--env", L.ENV, *args],
                 stdin=stdin, timeout=60)


def next_window_code(secret: bytes, after: int | None = None) -> tuple[str, int]:
    """A code from a time step later than ``after``: each code works only once."""
    while True:
        step = int(time.time() // 30)
        if after is None or step > after:
            return totp(secret, step), step
        time.sleep(1)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=os.path.join(L.PRIVATE, "results"))
    ap.add_argument("--rate", type=float, default=50)
    a = ap.parse_args()
    run = Run()
    ctx: dict = {}

    # ------------------------------------------------------------------ 1. isolation and health
    def health():
        if not L.running(L.GATEWAY):
            raise L.StepFailed("the lab is not running. Start it with: make live-up")
        if os.path.exists(L.CA):
            os.remove(L.CA)
        if L.health() != 0:
            raise L.StepFailed("health or isolation checks failed")
        sm = L.api("GET", "/readyz")
        return {"readyz": sm[0], "console": L.BASE}

    # ------------------------------------------------------------------ 2. sign-in, MFA, roles
    def sign_in():
        password = secrets.token_urlsafe(24)
        r = cli("create-user", "--role", "analyst", "--password-stdin", USER, stdin=password + "\n")
        made = r.returncode == 0
        if not made:
            r = cli("reset-password", "--password-stdin", USER, stdin=password + "\n")
            L.check(r.returncode == 0, f"{USER}: new random password set (kept in memory only)",
                    f"could not prepare {USER}: {(r.stdout + r.stderr).strip()[-300:]}")
            r = cli("reset-mfa", USER)
            L.check(r.returncode == 0, f"{USER}: previous two-step secret removed", f"reset-mfa failed: {r.stderr[-300:]}")
        else:
            L.ok(f"{USER} created as an analyst with a random password (kept in memory only)")
        st, body, _ = L.api("GET", "/api/v1/approvals")
        L.check(st == 401, "unauthenticated request to a protected endpoint is refused (401)", f"got {st}")
        st, body, _ = L.sign_in(USER, password + "x", None)
        L.check(st == 401, "a wrong password is refused (401)", f"got {st}")
        st, body, _ = L.sign_in(USER, password, None)
        L.check(st == 200, "password sign-in before two-step setup", f"sign-in failed: {st} {body}")
        tok = body["access_token"]
        st, setup, _ = L.api("POST", "/api/v1/auth/mfa/setup", {"password": password}, token=tok)
        L.check(st == 200 and "secret" in setup, "two-step setup started (secret kept in memory, not printed)",
                f"MFA setup failed: {st}")
        secret = base64.b32decode(setup["secret"])
        code, used = next_window_code(secret)
        st, en, _ = L.api("POST", "/api/v1/auth/mfa/enable", {"code": code}, token=tok)
        L.check(st == 200 and en.get("recovery_codes"), f"two-step sign-in enabled ({len(en['recovery_codes'])} recovery "
                "codes issued, not printed)", f"MFA enable failed: {st} {en}")
        L.api("POST", "/api/v1/auth/logout", {}, token=tok)
        st, body, hdr = L.sign_in(USER, password, None)
        L.check(st == 401 and hdr.get("x-mfa-required") == "1", "the password alone is now refused; a code is required",
                f"password-only sign-in returned {st}")
        st, body, _ = L.sign_in(USER, password, code)
        L.check(st == 401, "a code that was already used is refused (single use)", f"replayed code returned {st}")
        code, used = next_window_code(secret, used)
        st, body, _ = L.sign_in(USER, password, code)
        L.check(st == 200, "signed in with password and a fresh authenticator code", f"sign-in failed: {st} {body}")
        s = L.Session(body["access_token"], USER)
        st, out, _ = L.api("POST", "/api/v1/safety/mode?mode=autonomous", {}, token=s.token)
        L.check(st == 403, "role check: an analyst cannot change the automation mode (403)", f"got {st}")
        sm = s.get("/summary")
        L.check(sm["safety_mode"] == "supervised" and not sm["ml_enforcement"],
                "automation is supervised and AI enforcement is off (NGFW_ML_ENFORCE=0)",
                f"unexpected safety state: mode {sm['safety_mode']}, AI enforcement {sm['ml_enforcement']}")
        ctx["s"] = s
        password = secret = None
        return {"user": USER, "role": "analyst", "mfa": "TOTP enrolled and required", "safety_mode": sm["safety_mode"],
                "ml_enforcement": sm["ml_enforcement"]}

    # ------------------------------------------------------------------ 3. clean starting point
    def baseline():
        s = ctx["s"]
        for p in s.get("/approvals"):
            if p["event"].get("src_ip") == L.ATTACKER_IP:
                st, _ = s.post(f"/approvals/{p['id']}/reject")
                L.info(f"an earlier request {p['id']} was still pending; refused it ({st}) so this run starts clean")
        rules = [r for r in s.get("/rules") if r.get("src_ip") == L.ATTACKER_IP]
        L.check(not rules and not L.kernel_rules_for(L.ATTACKER_IP), "no API or kernel rule for the attacker",
                f"the attacker is already blocked ({rules}); run make live-undo first")
        p = L.probe(L.ATTACKER)
        L.check(p["ok"], f"attacker can reach the target before the test ({p['detail']})", p["detail"])
        return {"attacker_reachable": True}

    # ------------------------------------------------------------------ 4. normal traffic
    def normal():
        s = ctx["s"]
        before = L.sensor_flows(s)
        rc, lines, text = L.gen(L.CLIENT, "normal", "--dst", L.TARGET_IP, "--port", str(L.TARGET_PORT),
                                "--count", "20", "--rate", "4", "--seconds", "30", timeout=60)
        res = lines[-1] if lines else {}
        L.check(rc == 0 and res.get("succeeded") == 20, "20/20 HTTP requests from the client succeeded", f"{res} {text[-300:]}")
        grew = L.wait(lambda: L.sensor_flows(s) - before >= 10, 40, 2)
        L.check(bool(grew), f"the inline sensor reported {L.sensor_flows(s) - before} new flows",
                "the sensor did not report the client's flows")
        hosts = {h["ip"]: h for h in s.get("/hosts")}
        L.check(L.CLIENT_IP in hosts, f"the client {L.CLIENT_IP} is in the device list", "client not in the device list")
        sensor = s.get("/sensors")[0]
        L.check(not sensor.get("stale"), f"sensor {sensor['sensor']} is reporting", "the sensor is stale")
        return {"requests": res, "sensor_flows_new": L.sensor_flows(s) - before, "sensor": sensor["sensor"],
                "sensor_stats": {k: sensor["stats"].get(k) for k in ("packets", "flows_sent", "dropped")}}

    # ------------------------------------------------------------------ 5. attack and detection
    def attack():
        s = ctx["s"]
        started = time.time()
        rc, lines, text = L.gen(L.ATTACKER, "scan", "--dst", L.TARGET_IP, "--ports", "1-200", "--rate", str(a.rate),
                                "--seconds", "30", timeout=60)
        scan_ended = time.time()
        res = lines[-1] if lines else {}
        L.check(rc == 0 and res.get("attempts", 0) >= 30, f"scan sent {res.get('attempts')} connection attempts "
                f"({res.get('refused')} refused)", f"scan failed: {text[-300:]}")
        pa = L.wait(lambda: L.pending_for(s, L.ATTACKER_IP), 40, 1)
        L.check(bool(pa), f"approval request {pa and pa['id']}: {pa and pa['action']} (playbook {pa and pa['playbook']}, "
                f"origin {pa and pa['event'].get('origin')})", "no approval request within 40 s")
        det = L.wait(lambda: [e for e in L.alerts_for(s, L.ATTACKER_IP, started - 5)
                              if e.get("enforcement") == "awaiting_approval"], 40, 2)
        L.check(bool(det), f"detection: {det and det[-1].get('label')} by {det and det[-1].get('detector')} "
                f"({det and det[-1].get('rationale')})", "no detection event awaiting approval within 40 s")
        L.check(not L.kernel_rules_for(L.ATTACKER_IP), "before approval: no kernel rule for the attacker",
                "a rule was installed before anyone approved it")
        p = L.probe(L.ATTACKER)
        L.check(p["ok"], f"before approval: the attacker can still connect ({p['detail']})",
                f"the attacker was blocked before approval: {p['detail']}")
        ctx.update(approval=pa["id"], started=started, scan_ended=scan_ended)
        L.save_state(approval=pa["id"], attack_started=started)
        e = det[-1]
        return {"scan": res, "detection": {k: e.get(k) for k in ("ts", "label", "detector", "src_ip", "enforcement",
                                                                  "rationale", "sensor")},
                "approval": pa, "seconds_to_approval_request": round(pa["proposed_at"] - started, 2)}

    # ------------------------------------------------------------------ 6. approval and enforcement
    def approve():
        s = ctx["s"]
        st, out = s.post(f"/approvals/{ctx['approval']}/approve")
        L.check(st == 200 and out.get("status") == "executed" and out.get("outcome") == "ok",
                f"approved by {USER}: {out.get('result')}", f"approval did not complete: {st} {out}")
        rule = next((r for r in s.get("/rules") if r.get("src_ip") == L.ATTACKER_IP and r["action"] == "BLOCK"), None)
        L.check(bool(rule) and rule["enforcement"] == "enforced", f"API rule {rule and rule['rule_id']}: enforced",
                f"API rule state: {rule}")
        ctx["rule"] = rule["rule_id"]
        L.save_state(rule=rule["rule_id"])
        L.verify_block(s, rule["rule_id"])
        kern = [k for k in L.kernel_rules() if k["comment"] == rule["rule_id"]]
        return {"approval": out, "rule": rule, "kernel": kern, "nft": L.kernel_text(rule["rule_id"]),
                "attacker_probe": L.probe(L.ATTACKER, 2), "client_probe": L.probe(L.CLIENT)}

    # ------------------------------------------------------------------ 7. undo and recovery
    def undo():
        s = ctx["s"]
        # The inline scan detector keeps 10 s of evidence. Undoing sooner would let the first normal
        # connection afterwards meet the scan's own evidence and (correctly) trip the detector again.
        left = ctx["scan_ended"] + L.SCAN_WINDOW_S + 2 - time.time()
        if left > 0:
            L.info(f"waiting {left:.0f} s so the scan's evidence ({L.SCAN_WINDOW_S} s window) has expired before the undo")
            time.sleep(left)
        st, out = s.post(f"/soar/rollback/{ctx['approval']}")
        L.check(st == 200 and out.get("status") == "undone" and out.get("rules_removed") == 1 and not out.get("failed"),
                f"undo: {out.get('rules_removed')} rule removed, kernel confirmed", f"undo did not complete: {st} {out}")
        L.verify_recovery(s, ctx["rule"])
        time.sleep(6)           # the sensor reports every few seconds
        again = L.pending_for(s, L.ATTACKER_IP)
        L.check(not again, "recovery traffic did not trip a new detection (no new approval request)",
                f"a new approval request appeared after recovery: {again}")
        return {"rollback": out, "kernel_rules_for_attacker": L.kernel_rules_for(L.ATTACKER_IP),
                "attacker_probe": L.probe(L.ATTACKER), "client_probe": L.probe(L.CLIENT)}

    # ------------------------------------------------------------------ 8. audit
    def audit():
        s = ctx["s"]
        v = s.get("/audit/verify")
        L.check(v.get("valid") and v.get("keyed"), f"audit chain valid and keyed ({v.get('records_checked')} records)",
                f"audit verification failed: {v}")
        recs = [r for r in s.get("/audit?limit=1000") if r.get("ts", 0) >= ctx["started"] - 5]
        recs.sort(key=lambda r: r.get("ts", 0))
        det = [r for r in recs if r.get("src_ip") == L.ATTACKER_IP and r.get("enforcement") == "awaiting_approval"]
        appr = [r for r in recs if r.get("action") == "APPROVAL_APPROVE" and ctx["approval"] in json.dumps(r)]
        undo_ = [r for r in recs if r.get("action") == "SOAR_ROLLBACK" and ctx["approval"] in json.dumps(r)]
        L.check(bool(det), "audit: the detection (awaiting approval)", "no audit record of the detection")
        L.check(bool(appr), f"audit: {appr and appr[0].get('rationale')}", "no audit record of the approval")
        L.check(bool(undo_), f"audit: {undo_ and undo_[0].get('rationale')}", "no audit record of the undo")
        L.check(det[0]["ts"] <= appr[0]["ts"] <= undo_[0]["ts"], "audit order: detection, then approval, then undo",
                "the audit records are out of order")
        r = L.run([*L.COMPOSE, "exec", "-T", "gateway", "python", "-m", "ngfw.cli", "audit-verify", "--env", L.ENV])
        L.check(r.returncode == 0, "independent audit-verify in the gateway passed",
                f"audit-verify failed: {(r.stdout + r.stderr)[-300:]}")
        keep = ("ts", "type", "action", "label", "src_ip", "enforcement", "by", "rationale", "hash")
        return {"verify": v, "cli_verify": r.stdout.strip()[-300:],
                "sequence": [{k: x.get(k) for k in keep if k in x} for x in (det[:1] + appr[:1] + undo_[:1])]}

    order = [("isolation and health", health), ("sign-in, two-step and roles", sign_in), ("clean start", baseline),
             ("normal traffic", normal), ("attack and detection", attack), ("human approval and enforcement", approve),
             ("undo and recovery", undo), ("audit trail", audit)]
    for name, fn in order:
        if not run.stage(name, fn):
            break
    passed = len(run.stages) == len(order) and all(st["passed"] for st in run.stages)
    for name, _ in order[len(run.stages):]:
        run.stages.append({"stage": name, "passed": False, "skipped": "an earlier stage failed"})
    git = L.run(["git", "-C", L.ROOT, "rev-parse", "HEAD"]).stdout.strip()
    dirty = bool(L.run(["git", "-C", L.ROOT, "status", "--porcelain"]).stdout.strip())
    image = L.run(["docker", "image", "inspect", "-f", "{{.Id}}", L.IMAGE]).stdout.strip()
    summary = {"result": "PASS" if passed else "FAIL", "started": run.started, "seconds": round(time.time() - run.started, 1),
               "commit": git, "uncommitted_changes": dirty, "image": L.IMAGE, "image_id": image,
               "stages": run.stages}
    os.makedirs(a.out, exist_ok=True)
    path = os.path.join(a.out, time.strftime("demo-e2e-%Y%m%d-%H%M%S.json"))
    with open(path, "w") as f:
        json.dump(summary, f, indent=1, default=str)
    L.say(f"\n{L.BOLD}{'PASS' if passed else 'FAIL'}{L.END}: {sum(s['passed'] for s in run.stages)}/{len(order)} stages "
          f"in {summary['seconds']} s. Summary: {path}")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
