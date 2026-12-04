"""Objective demo: Zero Trust risk-based access, through the real API.

    python -m scripts.objective_zerotrust --out artifacts/experiments/objectives/zerotrust.json

Starts the real FastAPI application in-process (FastAPI TestClient) with authentication on, durable
SQLite state and a hash-chained audit log in a temporary folder, then runs four scripted scenarios:

1. risk-adaptive decision: the same request is ALLOWED, then needs STEP_UP, then is DENIED as the
   subject's behaviour-risk score rises; an ALLOWED session is ended by continuous verification;
2. micro-segmentation: a request from a segment the policy does not connect to the resource is refused;
3. just-in-time access: a one-minute grant allows access, then expires (the script waits in real time);
4. the audit trail: every decision and administrative change, and the hash-chain check.

**There is no real identity provider.** Identities and roles are records set through the API, and
``mfa_passed`` is the calling integration's statement (the PDP cannot check MFA). There is also no
login-event feed, so the behaviour-risk signal is raised in-process: failed-authentication events (as the
built-in simulator does) and flow records with a user (as the pipeline does) are fed to the running UEBA. Every access decision is
made by the real ``POST /api/v1/access/evaluate`` endpoint. AI enforcement is not enabled.
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

PW = "Correct-Horse-9-Battery"
CSRF = {"X-CogniSecure": "1"}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True)
    ap.add_argument("--jit-wait", type=float, default=62.0, help="seconds to wait for a 1-minute grant to expire")
    a = ap.parse_args()
    tmp = tempfile.mkdtemp(prefix="cs-zt-")
    for k in ("AUTH_DISABLED", "JWT_SECRET", "NGFW_ENV", "NGFW_PEP_TOKEN", "NGFW_METRICS_TOKEN", "CORS_ORIGINS",
              "NGFW_ML_ENFORCE", "NGFW_ML_ENFORCE_SCOPE"):
        os.environ.pop(k, None)
    os.environ.update({"SIM_AUTOSTART": "0", "BOOTSTRAP_ADMIN": f"root:{PW}", "NGFW_STATE": "sqlite",
                       "NGFW_STATE_PATH": os.path.join(tmp, "s.db"), "NGFW_AUDIT": os.path.join(tmp, "audit.jsonl"),
                       "NGFW_AUDIT_KEY": "k" * 40})
    from fastapi.testclient import TestClient

    import ngfw.api.server as server
    importlib.reload(server)
    log: list[dict] = []
    out: dict = {"started": time.time(), "identity_provider": "none (identities are API records; mfa_passed is asserted "
                 "by the caller)", "risk_signal_source": "failed-authentication events fed into the running UEBA "
                 "in-process (no login-event feed exists)", "ai_enforcement": "off (NGFW_ML_ENFORCE unset)", "steps": log}

    with TestClient(server.app) as c:
        ident = server.state["identity"]
        ident.create_user("analyst", PW, "analyst")
        root = {"Authorization": "Bearer " + ident.start_session("root", "admin"), **CSRF}
        analyst = {"Authorization": "Bearer " + ident.start_session("analyst", "analyst"), **CSRF}
        n = server.ngfw()

        def call(step: str, method: str, path: str, who=root, body=None, expect: int | None = 200) -> dict:
            r, retries = c.request(method, path, headers=who, json=body), 0
            while r.status_code == 429 and retries < 60:     # the API's own rate limit stays on: wait and retry
                time.sleep(1.0)
                retries += 1
                r = c.request(method, path, headers=who, json=body)
            res = r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text
            row = {"step": step, "request": f"{method} {path}", "body": body, "status": r.status_code, "response": res,
                   "t": round(time.time() - out["started"], 1)}
            if retries:
                row["rate_limited_retries"] = retries
            log.append(row)
            if expect is not None:
                assert r.status_code == expect, (step, r.status_code, res)
            print(f"[{row['t']:6.1f}s] {step}: {r.status_code} "
                  f"{res.get('decision', res.get('status', '')) if isinstance(res, dict) else ''}", flush=True)
            return res

        def evaluate(step, user, device, resource, src_ip, action="read", mfa=False) -> dict:
            return call(step, "POST", "/api/v1/access/evaluate", analyst,
                        {"user": user, "device": device, "resource": resource, "action": action, "mfa_passed": mfa,
                         "src_ip": src_ip})

        def failed_logins(user: str, k: int) -> None:
            for _ in range(k):
                n.ueba.observe_auth_failure(user)
            log.append({"step": f"inject {k} failed logins for {user} (in-process, as the simulator does)",
                        "risk_after": n.ueba.risk(user), "t": round(time.time() - out["started"], 1)})
            print(f"           {user}: {k} failed logins -> risk {n.ueba.risk(user)}", flush=True)

        # ---- setup: identities and device posture (the PDP is strict when authentication is on)
        for user, role in (("alice", "developer"), ("bob", "finance"), ("carol", "employee"), ("dave", "finance"),
                           ("erin", "developer")):
            call(f"set identity {user}={role}", "PUT", "/api/v1/access/identities", root,
                 {"user": user, "role": role, "enabled": True})
        call("device posture: all laptops compliant", "POST", "/api/v1/posture", analyst,
             [{"device": d, "compliant": True} for d in ("lt-alice", "lt-bob", "lt-carol", "lt-dave", "lt-erin")])

        # ---- 1. risk-adaptive decision (git-server: medium; step-up at 45, deny at 75)
        s1 = {}
        s1["baseline"] = evaluate("1a alice -> git-server, no MFA, baseline risk", "alice", "lt-alice", "git-server",
                                  "10.10.2.5")
        failed_logins("alice", 3)
        s1["after_3_failures"] = evaluate("1b same request after 3 failed logins", "alice", "lt-alice", "git-server",
                                          "10.10.2.5")
        failed_logins("alice", 2)
        s1["after_5_failures"] = evaluate("1c same request after 5 failed logins", "alice", "lt-alice", "git-server",
                                          "10.10.2.5")
        s1["after_5_failures_with_mfa"] = evaluate("1d same, caller asserts MFA passed", "alice", "lt-alice",
                                                   "git-server", "10.10.2.5", mfa=True)
        # critical resource (ledger-db: step-up 20, deny 45; JIT only). bob gets a grant while his risk is low.
        g = call("1e JIT request bob -> ledger-db read, 30 min", "POST", "/api/v1/access/jit", analyst,
                 {"user": "bob", "resource": "ledger-db", "actions": ["read"], "justification": "month-end close",
                  "minutes": 30})
        s1["bob_grant_status"] = g["status"]
        s1["bob_ledger_baseline"] = evaluate("1f bob -> ledger-db with MFA, baseline risk", "bob", "lt-bob",
                                             "ledger-db", "10.10.3.9", mfa=True)
        failed_logins("bob", 5)
        s1["bob_ledger_after_5_failures"] = evaluate("1g same request after 5 failed logins", "bob", "lt-bob",
                                                     "ledger-db", "10.10.3.9", mfa=True)
        revoked = n.housekeeping()
        log.append({"step": "1h continuous verification (pipeline housekeeping, in-process)", "result": revoked})
        s1["continuous_verification"] = revoked
        s1["sessions_after"] = call("1i open sessions", "GET", "/api/v1/access/sessions", analyst)
        g2 = call("1j new JIT request by bob at high risk", "POST", "/api/v1/access/jit", analyst,
                  {"user": "bob", "resource": "ledger-db", "actions": ["read"], "justification": "retry", "minutes": 30})
        s1["bob_second_grant_status"] = g2["status"]
        # behaviour-based UEBA: erin builds a baseline from ordinary flows (as the pipeline reports them for a
        # flow with a user), then one flow from an unseen device uploads far more than usual.
        now = time.time()
        for k in range(30):
            n.ueba.observe_flow("erin", ts=now - 1800 + k * 60, bytes_out=40_000 + 1_000 * (k % 7), dst="10.20.0.11",
                                device="lt-erin", now=now - 1800 + k * 60)
        log.append({"step": "1k erin: 30 ordinary flows (about 40 kB each, one device, one server) fed to UEBA in-process",
                    "risk_after": n.ueba.risk("erin"), "factors": dict(n.ueba.profiles["erin"].factors)})
        s1["erin_baseline"] = evaluate("1l erin -> ci-runner after an ordinary baseline", "erin", "lt-erin", "ci-runner",
                                       "10.10.2.8")
        n.ueba.observe_flow("erin", ts=now, bytes_out=600_000_000, dst="203.0.113.50", device="unknown-laptop", now=now)
        log.append({"step": "1m erin: one 600 MB upload from an unseen device to a new destination, fed to UEBA",
                    "risk_after": n.ueba.risk("erin"), "factors": dict(n.ueba.profiles["erin"].factors)})
        print(f"           erin: anomalous flow -> risk {n.ueba.risk('erin')} {n.ueba.profiles['erin'].factors}", flush=True)
        s1["erin_factors_after_anomaly"] = dict(n.ueba.profiles["erin"].factors)
        s1["erin_after_anomaly"] = evaluate("1n same request after the anomalous flow", "erin", "lt-erin", "ci-runner",
                                            "10.10.2.8")
        out["risk_adaptive"] = s1
        # just-enough access: an action outside the resource's allowed verbs for any role
        out["just_enough_access"] = {"alice_admin_on_git": evaluate(
            "1o alice -> git-server action 'admin' (allowed: read, write)", "alice", "lt-alice", "git-server",
            "10.10.2.5", action="admin", mfa=True)}

        # ---- 2. micro-segmentation (intranet-portal 10.20.0.10:443; git-server 10.20.0.11:22)
        s2 = {}
        s2["carol_from_corp"] = evaluate("2a carol -> intranet-portal from corp 10.10.1.7", "carol", "lt-carol",
                                         "intranet-portal", "10.10.1.7")
        s2["carol_from_iot"] = evaluate("2b carol -> intranet-portal from iot 10.40.0.7", "carol", "lt-carol",
                                        "intranet-portal", "10.40.0.7")
        s2["alice_git_from_finance"] = evaluate("2c alice -> git-server (ssh) from finance 10.10.3.20", "alice",
                                                "lt-alice", "git-server", "10.10.3.20", mfa=True)
        s2["path_checks"] = {f"{s} -> {d}:{p}": n.pdp.path_allowed(s, d, p) for s, d, p in
                             (("10.40.0.7", "10.30.0.10", 5432), ("10.10.1.7", "10.30.0.11", 1433),
                              ("10.10.2.5", "10.30.0.10", 5432), ("10.30.0.10", "10.10.1.7", 22))}
        out["micro_segmentation"] = s2

        # ---- 3. just-in-time access expiring
        s3 = {}
        s3["without_grant"] = evaluate("3a dave -> ledger-db, no grant", "dave", "lt-dave", "ledger-db", "10.10.3.11",
                                       mfa=True)
        g3 = call("3b JIT request dave -> ledger-db read, 1 minute", "POST", "/api/v1/access/jit", analyst,
                  {"user": "dave", "resource": "ledger-db", "actions": ["read"], "justification": "audit query",
                   "minutes": 1})
        s3["grant"] = g3
        s3["with_grant"] = evaluate("3c dave -> ledger-db within the grant", "dave", "lt-dave", "ledger-db",
                                    "10.10.3.11", mfa=True)
        s3["write_with_read_grant"] = evaluate("3d dave -> ledger-db write (grant is read only)", "dave", "lt-dave",
                                               "ledger-db", "10.10.3.11", action="write", mfa=True)
        print(f"           waiting {a.jit_wait:.0f} s for the grant to expire", flush=True)
        time.sleep(a.jit_wait)
        s3["after_expiry"] = evaluate("3e dave -> ledger-db after the grant expired", "dave", "lt-dave", "ledger-db",
                                      "10.10.3.11", mfa=True)
        s3["grant_after"] = next(x for x in call("3f list grants", "GET", "/api/v1/access/grants", analyst)
                                 if x["grant_id"] == g3["grant_id"])
        revoked = n.housekeeping()
        log.append({"step": "3g continuous verification after expiry", "result": revoked})
        s3["continuous_verification"] = revoked
        out["jit"] = s3

        # ---- 4. audit trail
        time.sleep(1.0)
        audit = call("4a audit search (all)", "GET", "/api/v1/audit?limit=1000", root)
        keep = [r for r in audit if r.get("type") in ("zt_access", "zt_session_revoked")
                or (r.get("type") == "admin" and r.get("action") in ("JIT_REQUEST", "IDENTITY_SET", "POSTURE_SET"))]
        out["audit_entries"] = [{k: r.get(k) for k in ("ts", "type", "action", "decision", "user", "resource", "risk",
                                                       "reasons", "requested_by", "by", "rationale", "reason",
                                                       "session_id", "grant_id", "hash") if k in r}
                                for r in sorted(keep, key=lambda r: r.get("ts", 0))]
        out["audit_verify"] = call("4b audit hash-chain verification", "GET", "/api/v1/audit/verify", root)
        out["decisions_logged_by_pdp"] = len(call("4c PDP decision list", "GET", "/api/v1/access/decisions?limit=1000",
                                                  analyst))

    out["finished"] = time.time()
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w") as f:
        json.dump(out, f, indent=1, default=str)
    print("wrote", a.out)


if __name__ == "__main__":
    main()
