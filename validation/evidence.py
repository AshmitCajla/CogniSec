"""Collect and judge the evidence that needs real time, hardware, machines or people.

    python3 validation/evidence.py COMMAND --help

Every check prints BLOCKED or FAILED until real evidence meets its requirement. **A script or a filled-in
template is not evidence by itself.** Results must still be reviewed by a person, and cannot show that
the evidence is honest. Nothing here attacks, changes or reconfigures anything. Uses only the standard library.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import random
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DAY = 86400
GENESIS = "0" * 64


def finish(name: str, problems: list[str], detail: dict, failed: bool = False) -> int:
    status = "FAILED" if failed else "BLOCKED" if problems else "REQUIREMENT MET (a person must still review it)"
    print(json.dumps({"check": name, "status": status, "problems": problems, **detail}, indent=1))
    return 1 if failed else 3 if problems else 0


# ---------------------------------------------------------------- a log that shows if it was edited
def append(path: str, record: dict) -> None:
    prev = GENESIS
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                prev = json.loads(line)["hash"]
    body = json.dumps(record, sort_keys=True)
    row = {"prev": prev, "record": record, "hash": hashlib.sha256((prev + body).encode()).hexdigest()}
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(row) + "\n")
        f.flush()
        os.fsync(f.fileno())


def read_chain(path: str) -> list[dict]:
    prev, out = GENESIS, []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            row = json.loads(line)
            want = hashlib.sha256((prev + json.dumps(row["record"], sort_keys=True)).encode()).hexdigest()
            if row["prev"] != prev or row["hash"] != want:
                raise ValueError(f"line {n} was changed, removed or moved")
            prev = row["hash"]
            out.append(row["record"])
    return out


def machine() -> dict:
    """Identifies this computer without revealing its serial number."""
    raw = ""
    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        if os.path.exists(p):
            with open(p) as f:
                raw = f.read().strip()
            break
    boot = ""
    if os.path.exists("/proc/sys/kernel/random/boot_id"):
        with open("/proc/sys/kernel/random/boot_id") as f:
            boot = f.read().strip()
    container = os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv")
    virtual = "unknown"
    try:
        virtual = subprocess.run(["systemd-detect-virt"], capture_output=True, text=True, timeout=5).stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        pass
    return {"machine": hashlib.sha256(("cognisecure:" + raw).encode()).hexdigest()[:16] if raw else None,
            "boot_id": boot or None, "container": container, "virtualisation": virtual, "system": platform.platform()}


# ---------------------------------------------------------------- 1. 14 days of monitoring
def sample(base: str, context=None) -> dict:
    t0 = time.time()
    try:
        with urllib.request.urlopen(base.rstrip("/") + "/readyz", timeout=10, context=context) as r:
            body, code = r.read(65536), r.status
    except urllib.error.HTTPError as e:
        body, code = e.read(65536), e.code
    except OSError as e:
        return {"t": t0, "up": False, "ready": False, "error": type(e).__name__}
    try:
        ready = bool(json.loads(body).get("ready"))
    except (ValueError, AttributeError):
        ready = False
    return {"t": t0, "up": True, "ready": ready and code == 200, "code": code, "ms": round((time.time() - t0) * 1000, 1)}


def cmd_soak_run(a) -> int:
    context = None
    if a.ca:
        import ssl
        context = ssl.create_default_context(cafile=a.ca)
    end = time.time() + a.days * DAY
    append(a.log, {"t": time.time(), "start": True, **machine()})
    while time.time() < end:
        append(a.log, sample(a.url, context))
        time.sleep(max(1, 60 - time.time() % 60))
    return cmd_soak_check(a)


def judge_soak(rows: list[dict], now: float, days: float = 14) -> tuple[list[str], dict]:
    samples = [r for r in rows if "up" in r]
    if len(samples) < 2:
        return ["no samples"], {}
    times = [r["t"] for r in samples]
    problems = []
    if any(b <= a for a, b in zip(times, times[1:])):
        problems.append("sample times go backwards or repeat")
    if times[-1] > now + 300:
        problems.append("some samples are dated in the future")
    span = (times[-1] - times[0]) / DAY
    worst = max(b - a for a, b in zip(times, times[1:]))
    ready = sum(r["ready"] for r in samples) / len(samples)
    if span < days:
        problems.append(f"{span:.2f} of {days:g} days recorded")
    if len(samples) < 0.99 * span * 1440:
        problems.append(f"only {len(samples)} of about {span * 1440:.0f} one-minute samples exist")
    if worst > 600:
        problems.append(f"the longest gap was {worst / 60:.1f} minutes; the limit is 10")
    if ready < 0.995:
        problems.append(f"ready in {ready:.3%} of samples; at least 99.5% is needed")
    return problems, {"days": round(span, 3), "samples": len(samples), "ready_share": ready, "longest_gap_s": round(worst),
                      "not_ready_samples": sum(not r["ready"] for r in samples)}


def cmd_soak_check(a) -> int:
    try:
        rows = read_chain(a.log)
    except (OSError, ValueError, KeyError, TypeError) as e:
        return finish("14-day monitoring", [f"the log cannot be used: {e}"], {}, failed=not isinstance(e, OSError))
    problems, detail = judge_soak(rows, time.time())
    return finish("14-day monitoring", problems, detail)


# ---------------------------------------------------------------- 2 and 3. physical gateway and throughput
def judge_throughput(d: dict, env: dict, need_mbps: float, max_loss: float) -> tuple[list[str], dict]:
    problems = []
    if env["container"]:
        problems.append("this ran in a container. Run it on the gateway's own hardware")
    if env["virtualisation"] not in ("none",):
        problems.append(f"this is not confirmed to be physical hardware (virtualisation: {env['virtualisation']})")
    results = {}
    for name in ("without_cognisecure", "with_cognisecure"):
        r = d.get(name) or {}
        if "end" not in r:
            problems.append(f"there is no iperf3 result for {name}")
            continue
        end = r["end"]
        seconds = end.get("sum", end.get("sum_received", {})).get("seconds", 0)
        if "sum" in end and "lost_percent" in end["sum"]:
            results[name] = {"mbps": end["sum"]["bits_per_second"] / 1e6, "loss_pct": end["sum"]["lost_percent"]}
        else:
            results[name] = {"mbps": end["sum_received"]["bits_per_second"] / 1e6, "loss_pct": None}
            problems.append(f"{name} must be a UDP test, so that packet loss is measured")
        if seconds < 300:
            problems.append(f"{name} ran for {seconds:.0f} seconds; at least 300 are needed")
    if not problems:
        got = results["with_cognisecure"]
        if got["mbps"] < need_mbps:
            problems.append(f"{got['mbps']:.0f} Mbit/s is below your requirement of {need_mbps:.0f}")
        if got["loss_pct"] > max_loss:
            problems.append(f"{got['loss_pct']:.3f}% packet loss is above your limit of {max_loss}%")
    return problems, results


def cmd_throughput(a) -> int:
    d = {}
    for name, path in (("without_cognisecure", a.without), ("with_cognisecure", a.with_)):
        try:
            with open(path) as f:
                d[name] = json.load(f)
        except (OSError, ValueError) as e:
            print(f"{path}: {e}", file=sys.stderr)
    env = machine()
    problems, results = judge_throughput(d, env, a.need_mbps, a.max_loss)
    return finish("physical gateway throughput and loss", problems, {"results": results, "environment": env})


# ---------------------------------------------------------------- 4 and 7. reboots, and another machine
def snapshot() -> dict:
    sys.path.insert(0, ROOT)
    from ngfw.audit import AuditLog
    from ngfw.state.store import SQLiteStore
    path, audit = os.environ["NGFW_STATE_PATH"], os.environ["NGFW_AUDIT"]
    store = SQLiteStore(path)
    rules = sorted(r["rule_id"] for r in store.hvals("rules") if r.get("ttl_seconds") is None)
    users = sorted(u["username"] for u in store.hvals("users"))
    v = AuditLog.verify(audit)
    kernel = None
    try:
        r = subprocess.run(["nft", "list", "table", "inet", "cognisecure"], capture_output=True, text=True, timeout=10)
        kernel = r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        pass
    return {"t": time.time(), **machine(), "permanent_rules": rules,
            "users_hash": hashlib.sha256("\n".join(users).encode()).hexdigest(), "users": len(users),
            "stopped": bool((store.hget("settings", "enforcement") or {}).get("suspended")),
            "audit": {k: v.get(k) for k in ("valid", "complete", "keyed", "records_checked")}, "kernel_table": kernel}


def same_data(a: dict, b: dict) -> list[str]:
    problems = []
    if not a["permanent_rules"]:
        problems.append("the first snapshot has no permanent rule to compare. Add one")
    if a["permanent_rules"] != b["permanent_rules"]:
        problems.append("the permanent rules are different")
    if a["users_hash"] != b["users_hash"] or not a["users"]:
        problems.append("the users are different or missing")
    for name, s in (("first", a), ("second", b)):
        if not (s["audit"]["valid"] and s["audit"]["complete"] and s["audit"]["keyed"]):
            problems.append(f"the {name} audit log is not valid, complete and keyed")
    if b["audit"]["records_checked"] < a["audit"]["records_checked"]:
        problems.append("audit records are missing")
    if a["container"] or b["container"]:
        problems.append("at least one snapshot was taken in a container")
    if not a["machine"] or not b["machine"]:
        problems.append("a computer could not be identified (Linux with /etc/machine-id is needed)")
    if b["t"] <= a["t"]:
        problems.append("the second snapshot is not later than the first")
    return problems


def judge_reboot(a: dict, b: dict) -> list[str]:
    p = same_data(a, b)
    if a["machine"] != b["machine"]:
        p.append("these are different computers")
    if not a["boot_id"] or a["boot_id"] == b["boot_id"]:
        p.append("the computer was not restarted between the snapshots")
    if a["kernel_table"] is not True or b["kernel_table"] is not True:
        p.append("the firewall table was not in the kernel in both snapshots (run this as root)")
    return p


def judge_recovery(a: dict, b: dict) -> list[str]:
    p = same_data(a, b)
    if a["machine"] == b["machine"]:
        p.append("both snapshots are from the same computer")
    return p


def cmd_snapshot(a) -> int:
    with open(a.out, "x") as f:
        json.dump(snapshot(), f, indent=1)
    print(f"saved {a.out}")
    return 0


def cmd_compare(a) -> int:
    with open(a.before) as f, open(a.after) as g:
        before, after = json.load(f), json.load(g)
    judge = judge_reboot if a.kind == "reboot" else judge_recovery
    return finish(f"{a.kind} evidence", judge(before, after), {"before": before["t"], "after": after["t"]})


# ---------------------------------------------------------------- 6. a real identity provider
def cmd_oidc(a) -> int:
    """Check a real, short-lived token, typed on standard input, against the configured provider."""
    sys.path.insert(0, ROOT)
    from ngfw.security.auth import _decode_oidc
    url = os.getenv("OIDC_JWKS_URL", "")
    problems = []
    if not re.match(r"https://", url) or re.match(r"https://(localhost|127\.|\[::1\])", url):
        problems.append("OIDC_JWKS_URL must be a real provider's https address")
    token = sys.stdin.read().strip()
    if token.count(".") != 2:
        problems.append("no token was given on standard input")
    if problems:
        return finish("external identity provider", problems, {})

    def accepted(t: str) -> bool:
        try:
            return _decode_oidc(t) is not None
        except Exception:
            return False
    head, body, sig = token.split(".")
    swapped = ("A" if body[10] != "A" else "B")
    checks = {"a real token is accepted": accepted(token),
              "a changed token is refused": not accepted(f"{head}.{body[:10]}{swapped}{body[11:]}.{sig}"),
              "a token with no signature is refused": not accepted(f"{head}.{body}.")}
    for name, wrong in (("OIDC_AUDIENCE", "wrong-audience"), ("OIDC_ISSUER", "https://wrong.example")):
        old = os.environ.get(name)
        os.environ[name] = wrong
        checks[f"a token for another {name[5:].lower()} is refused"] = not accepted(token)
        if old is None:
            del os.environ[name]
        else:
            os.environ[name] = old
    bad = [k for k, ok in checks.items() if not ok]
    return finish("external identity provider", bad, {"checks": checks, "still_to_test_by_hand":
                  ["an expired token", "a disabled user", "key rotation", "an outage at the provider"]}, failed=bool(bad))


# ---------------------------------------------------------------- 8. false alarms on production traffic
def wilson_upper(k: int, n: int, z: float = 1.96) -> float:
    if not n:
        return 1.0
    p, d = k / n, 1 + z * z / n
    return min(1.0, (p + z * z / (2 * n) + z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / d)


def cmd_alerts_sample(a) -> int:
    """Pick random AI alerts from a verified audit log, for a person to label."""
    sys.path.insert(0, ROOT)
    from ngfw.audit import AuditLog
    v = AuditLog.verify(a.audit)
    if not (v["valid"] and v["complete"]):
        return finish("false-alarm sample", [f"the audit log is not valid and complete: {v.get('reason')}"], {}, failed=True)
    found = [r["record"] for r in AuditLog(a.audit)._iter()
             if r["record"].get("type") == "flow" and not r["record"].get("detector")
             and r["record"].get("label") not in ("BENIGN", "RULE_MATCH", "UNINSPECTED", None)]
    picked = random.Random(a.seed).sample(found, min(a.count, len(found)))
    rows = [{"flow_id": r.get("flow_id"), "ts": r.get("ts"), "label": r.get("label"), "score": r.get("threat_score"),
             "port": r.get("dst_port"), "verdict": "", "reviewer": "", "why": ""} for r in picked]
    with open(a.out, "x") as f:
        json.dump({"alerts_in_log": len(found), "seed": a.seed, "flows_analysed": None, "days": None,
                   "instructions": "Set verdict to attack, false_alarm or unsure. Fill in reviewer and why. Set "
                                   "flows_analysed (from cs_flows_total) and days.", "alerts": rows}, f, indent=1)
    print(f"{len(rows)} of {len(found)} AI alerts saved to {a.out} for review")
    return 0


def judge_alerts(d: dict) -> tuple[list[str], dict]:
    rows, total, flows, days = d["alerts"], d["alerts_in_log"], d.get("flows_analysed"), d.get("days")
    problems = []
    if not rows and total:
        problems.append("no alerts were sampled")
    if total and len(rows) < min(total, 300):
        problems.append(f"{len(rows)} alerts were sampled; {min(total, 300)} are needed")
    unlabelled = [r for r in rows if r["verdict"] not in ("attack", "false_alarm") or not r["reviewer"] or not r["why"]]
    if unlabelled:
        problems.append(f"{len(unlabelled)} alerts have no clear verdict, reviewer and reason")
    if not flows or flows < 100_000:
        problems.append("at least 100,000 real flows must have been analysed")
    if not days or days < 14:
        problems.append("the traffic must cover at least 14 days")
    if problems:
        return problems, {}
    wrong = sum(r["verdict"] == "false_alarm" for r in rows)
    share = wilson_upper(wrong, len(rows)) if rows else 0.0
    # An upper estimate that treats all flows as normal. Attacks should be far rarer than normal flows.
    upper = min(1.0, share * total / flows) if rows else wilson_upper(0, flows)
    out = {"sampled": len(rows), "false_alarms_in_sample": wrong, "alerts": total, "flows": flows,
           "false_alarm_rate_upper_estimate": upper,
           "note": "missed attacks are not measured. This is one network only"}
    if upper > 0.001:
        problems.append(f"the upper estimate, {upper:.4%}, is above the 0.1% limit for AI blocking")
    return problems, out


def cmd_alerts_check(a) -> int:
    with open(a.file) as f:
        problems, detail = judge_alerts(json.load(f))
    return finish("false alarms on production traffic (AI blocking must stay off either way until every "
                  "requirement in docs/EXPERIMENTAL_METHODOLOGY.md is met)", problems, detail)


# ---------------------------------------------------------------- 5 and 9. people's decisions
REQUIRED = {
    "pentest": ["tester_organisation", "tester_contact", "independent_of_the_project", "authorisation_reference", "start_date",
                "end_date", "version_tested", "commit_tested", "report_sha256", "critical_open", "high_open", "signed_off_by"],
    "licence": ["licence", "decided_by", "decision_date", "legal_reviewer", "scapy_test_use_reviewed",
                "debian_packages_reviewed", "datasets_and_models_reviewed"],
}


def judge_decision(kind: str, d: dict, report: bytes | None) -> list[str]:
    problems = [f"{k} is empty" for k in REQUIRED[kind] if d.get(k) in (None, "", [])]
    if kind == "pentest" and not problems:
        if d["independent_of_the_project"] is not True:
            problems.append("the tester must be independent of the project")
        if d["critical_open"] != 0 or d["high_open"] != 0:
            problems.append("critical or high findings are still open")
        if report is None or hashlib.sha256(report).hexdigest() != d["report_sha256"]:
            problems.append("the report file is missing or does not match report_sha256")
    if kind == "licence" and not problems:
        problems += [f"{k} must be true" for k in REQUIRED["licence"][4:] if d[k] is not True]
    return problems


def cmd_decision(a) -> int:
    report = None
    if a.report and os.path.exists(a.report):
        with open(a.report, "rb") as f:
            report = f.read()
    with open(a.file) as f:
        d = json.load(f)
    return finish(f"{a.kind} record", judge_decision(a.kind, d, report), {})


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add(name, fn, text, *args):
        p = sub.add_parser(name, help=text)
        p.set_defaults(fn=fn)
        for flag, kw in args:
            p.add_argument(flag, **kw)
    need = {"required": True}
    add("soak-run", cmd_soak_run, "record readiness every minute (run it on another computer)", ("--url", need),
        ("--log", need), ("--days", {"type": float, "default": 14.1}), ("--ca", {"help": "your certificate authority (PEM)"}))
    add("soak-check", cmd_soak_check, "judge the 14-day log", ("--log", need))
    add("throughput", cmd_throughput, "judge two iperf3 -u -J results, on the gateway's own hardware",
        ("--without", need), ("--with", {**need, "dest": "with_"}), ("--need-mbps", {**need, "type": float}),
        ("--max-loss", {**need, "type": float}))
    add("snapshot", cmd_snapshot, "save a summary of the current data (stop nothing)", ("--out", need))
    add("compare", cmd_compare, "judge two snapshots", ("kind", {"choices": ["reboot", "recovery"]}),
        ("before", {}), ("after", {}))
    add("oidc", cmd_oidc, "check a real provider. Give the token on standard input, never as an argument")
    add("alerts-sample", cmd_alerts_sample, "pick random AI alerts for people to label", ("--audit", need), ("--out", need),
        ("--count", {"type": int, "default": 300}), ("--seed", {"type": int, "default": 1}))
    add("alerts-check", cmd_alerts_check, "judge the labelled alerts", ("file", {}))
    add("decision", cmd_decision, "check a completed record", ("kind", {"choices": sorted(REQUIRED)}), ("file", {}),
        ("--report", {"help": "the tester's report"}))
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
