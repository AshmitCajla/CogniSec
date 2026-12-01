"""One strict test runner for every suite. It never turns missing evidence into a pass.

    python3 scripts/run_tests.py GROUP [--out DIR]        (GROUP: see --list)

A suite PASSES only if its command succeeded **and** its output proves that enough tests ran:

* pytest suites print a ``CS_RESULT`` line (tests/conftest.py). A missing line, too few passes, any
  failure, or a skip that is not listed for that suite all mean FAILED.
* script suites must print enough ``PASS`` lines and no ``FAIL`` lines, whatever their exit code says.
* scanners must print their expected "clean" message, so a scanner that did not run cannot pass.

Exit code 3 together with a ``BLOCKED:`` line means BLOCKED BY ENVIRONMENT, which is never a pass.
The runner exits 0 if everything passed, 1 if anything failed, or 3 if something was blocked.
Uses only the standard library.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASSED, FAILED, BLOCKED = "PASSED", "FAILED", "BLOCKED BY ENVIRONMENT"
TYPED = ["ngfw/security", "ngfw/soar", *(f"ngfw/{m}.py" for m in (
    "audit", "backup", "maintenance", "state/store", "dataplane/packet", "dataplane/flowtracker", "dataplane/inline",
    "dataplane/sender", "dataplane/supervisor", "firewall/nft", "firewall/enforcer", "firewall/protections", "firewall/states"))]
NO_DATASET = "CIC-IDS2017 data not present"


def _tool(packages: str, command: str) -> list[str]:
    return ["docker", "run", "--rm", "-v", f"{ROOT}:/repo:ro", "-w", "/repo", "python:3.12-slim", "sh", "-c",
            f"pip install -q --disable-pip-version-check --root-user-action=ignore {packages} && {command}"]


def suites(image: str) -> dict[str, dict]:
    """``min`` is the fewest passes that count as a real run. Raise it when tests are added."""
    ignore = [x for d in ("enforcement", "e2e", "failure", "frontend", "performance")
              for x in ("--ignore", f"tests/{d}")]
    return {
        "product": {"title": "Product tests (unit, API, auth, AI, security, recovery...)", "min": 600,
                    "allow_skips": [NO_DATASET], "cmd": ["./scripts/image_tests.sh", "tests", *ignore]},
        "enforcement": {"title": "Firewall enforcement (real kernel and packets)", "min": 53,
                        "cmd": ["./scripts/enforcement_lab.sh"]},
        "e2e": {"title": "User journey on a live gateway", "min": 26,
                "cmd": ["./scripts/e2e_lab.sh"], "env": {"SKIP_BUILD": "1"}},
        "failure": {"title": "Real failures (full disk, Redis outage, locked database...)", "min": 30,
                    "cmd": ["./scripts/failure_lab.sh"]},
        "resources": {"title": "Low memory, low CPU, sudden kill and restart", "kind": "script", "min": 11,
                      "cmd": ["./scripts/resource_lab.sh"]},
        "frontend": {"title": "Console in a real browser", "min": 32, "cmd": ["./scripts/frontend_lab.sh"]},
        "performance": {"title": "Performance limits", "min": 6,
                        "cmd": ["./scripts/image_tests.sh", "tests/performance"]},
        "deploy-files": {"title": "Deployment file validation", "kind": "script", "min": 15,
                         "cmd": ["./scripts/validate_deploy.sh"]},
        "deploy-smoke": {"title": "Running deployment, including TLS", "kind": "script", "min": 45,
                         "cmd": ["./scripts/deploy_smoke.sh"]},
        "monitoring": {"title": "Live monitoring: real alerts, resolved alerts, webhook and dashboard", "kind": "script",
                       "min": 18, "cmd": ["./scripts/monitoring_lab.sh"]},
        "lint": {"title": "Static analysis (errors)", "kind": "scan", "expect": r"All checks passed",
                 "cmd": _tool("ruff", "ruff check --no-cache --select E9,F ngfw scripts tests lab/traffic")},
        # the code that must not fail: sign-in, stored data, the firewall, packets and responses
        "types": {"title": "Type checks (security, storage, firewall, packet and response code)", "kind": "scan",
                  "expect": r"Success: no issues found in (2[1-9]|[3-9]\d) source files",
                  "cmd": _tool("mypy==1.13.0", "mypy --ignore-missing-imports --check-untyped-defs --follow-imports=silent "
                               "--disable-error-code=var-annotated --disable-error-code=empty-body "
                               "--disable-error-code=import-untyped --cache-dir=/dev/null " + " ".join(TYPED))},
        "bandit": {"title": "Static analysis (high-severity security)", "kind": "scan",
                   "expect": r"High: 0[\s\S]*High: \d+[\s\S]*Files skipped \(0\)",
                   "cmd": _tool("bandit", "bandit -r ngfw -lll")},
        "pip-audit": {"title": "Python dependency vulnerabilities", "kind": "scan",
                      "expect": r"No known vulnerabilities found",
                      "cmd": _tool("pip-audit", "pip-audit -r requirements.lock --no-deps --disable-pip")},
        "npm-audit": {"title": "Console dependency vulnerabilities", "kind": "scan", "expect": r"found 0 vulnerabilities",
                      "cmd": ["docker", "run", "--rm", "-v", f"{ROOT}/dashboard:/ui:ro", "-w", "/ui", "node:22-alpine",
                              "npm", "audit", "--package-lock-only"]},
        "secrets": {"title": "Secrets in files and Git history", "kind": "scan",
                    "expect": r"[1-9]\d* commits scanned[\s\S]*no leaks found",
                    "cmd": ["docker", "run", "--rm", "-v", f"{ROOT}:/repo:ro", "zricethezav/gitleaks:v8.21.2", "git",
                            "/repo", "--no-banner", "--redact", "--no-color"]},
        "image-scan": {"title": "Image vulnerabilities (fixable, high or critical)", "kind": "scan",
                       "expect": r"Total: 0 \(HIGH: 0, CRITICAL: 0\)",
                       "cmd": ["docker", "run", "--rm", "-v", "/var/run/docker.sock:/var/run/docker.sock",
                               "aquasec/trivy:0.58.1", "image", "-q", "--scanners", "vuln", "--severity", "HIGH,CRITICAL",
                               "--ignore-unfixed", "--exit-code", "1", image]},
        "source": {"title": "Complete, clean source tree", "kind": "script", "min": 5,
                   "cmd": ["./scripts/check_source.sh"]},
    }


GROUPS = {
    "test": ["product"],
    "enforcement-test": ["enforcement"],
    "e2e-test": ["e2e"],
    "failure-test": ["failure", "resources"],
    "frontend-test": ["frontend"],
    "performance-test": ["performance"],
    "deployment-test": ["deploy-files", "deploy-smoke"],
    "security-test": ["product", "enforcement", "e2e", "failure", "resources", "lint", "types", "bandit", "pip-audit", "npm-audit",
                      "secrets", "image-scan"],
}
GROUPS["release-check"] = ["source", *GROUPS["security-test"], "frontend", "performance", "deploy-files", "deploy-smoke",
                           "monitoring"]
GROUPS["monitoring-test"] = ["monitoring"]

# Never run, so never counted as passed. Printed with every full run.
NOT_RUN = [
    (BLOCKED, "Public datasets CIC-IDS2017 and UNSW-NB15", "the owner must download the files"),
    (BLOCKED, "Physical network hardware, Wi-Fi AP, XDP and GPU", "no such hardware here"),
    (BLOCKED, "Independent penetration test", "needs an outside tester"),
    (BLOCKED, "Real identity provider", "needs a test tenant"),
    ("NOT VERIFIED", "Live Kubernetes cluster", "the Helm output is validated, but not installed"),
    ("NOT VERIFIED", "Days-long operation and real reboots", "not attempted"),
    ("NOT VERIFIED", "GitHub Actions workflows", "the repository has no remote"),
    ("NOT IMPLEMENTED", "Scale-out workers", "nothing sends them flows"),
    ("NOT IMPLEMENTED", "Self-service password reset", "administrators reset passwords"),
    (BLOCKED, "Delivery of alerts to your own email, chat or on-call tool", "only a local test webhook is tested"),
    (BLOCKED, "Recovery on another machine", "a separate installation in the same container is tested"),
]


def judge(suite: dict, code: int, text: str) -> tuple[str, str, dict]:
    """(status, why, counts) from a command's exit code *and* its output."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    if code == 3 and re.search(r"^BLOCKED: ", text, re.M):
        return BLOCKED, re.search(r"^BLOCKED: (.*)", text, re.M).group(1), {}
    kind, problems, counts = suite.get("kind", "pytest"), [], {}
    if code != 0:
        problems.append(f"exit code {code}")
    if kind == "pytest":
        lines = re.findall(r"^CS_RESULT (\{.*\})\s*$", text, re.M)
        if len(lines) != 1:
            return FAILED, "; ".join([*problems, f"expected one result line, found {len(lines)}: the tests may not have run"]), {}
        counts = json.loads(lines[0])
        bad = {k: counts.get(k, 0) for k in ("failed", "errors", "xfailed", "xpassed", "deselected") if counts.get(k, 0)}
        if bad:
            problems.append(", ".join(f"{v} {k}" for k, v in bad.items()))
        if counts["passed"] < suite["min"]:
            problems.append(f"only {counts['passed']} passed; at least {suite['min']} are required")
        for reason in counts["skip_reasons"]:
            if not any(a in reason for a in suite.get("allow_skips", [])):
                problems.append(f"unexpected skip: {reason}")
        detail = f"{counts['passed']} passed, {counts['skipped']} skipped"
    elif kind == "script":
        counts = {"passed": len(re.findall(r"^PASS\b", text, re.M)), "failed": len(re.findall(r"^FAIL\b", text, re.M))}
        if counts["failed"]:
            problems.append(f"{counts['failed']} check(s) failed")
        if counts["passed"] < suite["min"]:
            problems.append(f"only {counts['passed']} checks passed; at least {suite['min']} are required")
        detail = f"{counts['passed']} checks passed"
    elif kind == "scan":
        if not re.search(suite["expect"], text):
            problems.append("the expected result was not printed: the scan may not have run")
        detail = "clean"
    else:
        raise ValueError(f"unknown kind {kind!r}")
    return (FAILED, "; ".join(problems), counts) if problems else (PASSED, detail, counts)


def run(name: str, suite: dict, out: str, image: str) -> dict:
    print(f"== {suite['title']}", flush=True)
    started, log = time.time(), os.path.join(out, f"{name}.log")
    env = {**os.environ, "PRODUCT": image, **suite.get("env", {})}
    for k in ("PYTEST_ADDOPTS",):           # could quietly deselect tests
        env.pop(k, None)
    with open(log, "w") as f:
        try:
            code = subprocess.run(suite["cmd"], cwd=ROOT, env=env, stdout=f, stderr=subprocess.STDOUT,
                                  timeout=suite.get("timeout", 3600)).returncode
        except subprocess.TimeoutExpired:
            code = 124
        except OSError as e:
            f.write(f"could not run: {e}\n")
            code = 127
    with open(log, errors="replace") as f:
        text = f.read()
    status, why, counts = judge(suite, code, text)
    if status == FAILED:
        print("\n".join(text.splitlines()[-25:]))
    print(f"   {status}: {why}", flush=True)
    return {"suite": name, "title": suite["title"], "status": status, "detail": why, "counts": counts, "exit_code": code,
            "seconds": round(time.time() - started, 1)}


def git(*args: str) -> str:
    r = subprocess.run(["git", "-C", ROOT, *args], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else "unknown"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("group", nargs="?", choices=[*GROUPS])
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--out", help="folder for logs and summary.json (must be outside the repository)")
    a = ap.parse_args(argv)
    image = os.getenv("IMAGE", "cognisecure/ngfw:2.0.0-rc2")
    every = suites(image)
    if a.list or not a.group:
        for g, names in GROUPS.items():
            print(f"{g}: {', '.join(names)}")
        return 0 if a.list else 2
    out = os.path.abspath(a.out) if a.out else tempfile.mkdtemp(prefix="cs-tests-")
    if os.path.commonpath([out, ROOT]) == ROOT:
        print("--out must be outside the repository")
        return 2
    os.makedirs(out, exist_ok=True)
    if subprocess.run(["docker", "info"], capture_output=True).returncode:
        print("BLOCKED: Docker is not running, so nothing was tested")
        return 3
    inspect = subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", image], capture_output=True, text=True)
    if inspect.returncode:
        print(f"BLOCKED: build {image} first (make image)")
        return 3
    commit, dirty = git("rev-parse", "HEAD"), bool(git("status", "--porcelain"))
    rows = [run(n, every[n], out, image) for n in GROUPS[a.group]]
    print(f"\nSUMMARY of {a.group}. Image {inspect.stdout.strip()[:19]}, commit {commit[:12]}"
          f"{' with uncommitted changes' if dirty else ''}\nLogs: {out}")
    for r in rows:
        print(f"{r['status']:24}{r['title']:64}{r['detail']}")
    extra = NOT_RUN if len(rows) > 5 else []
    for status, what, why in extra:
        print(f"{status:24}{what:64}{why}")
    worst = 1 if any(r["status"] == FAILED for r in rows) else 3 if any(r["status"] == BLOCKED for r in rows) else 0
    with open(os.path.join(out, "summary.json"), "w") as f:
        json.dump({"group": a.group, "image": image, "image_id": inspect.stdout.strip(), "commit": commit,
                   "uncommitted_changes": dirty, "exit_code": worst, "results": rows,
                   "not_run": [{"status": s, "what": w, "why": y} for s, w, y in extra]}, f, indent=1)
    return worst


if __name__ == "__main__":
    sys.exit(main())
