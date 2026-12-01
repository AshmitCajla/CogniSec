"""Build a versioned, verified release ZIP outside the repository.

  python scripts/release.py --results SUMMARY.json [--out DIR]

SUMMARY.json comes from ``python3 scripts/run_tests.py release-check --out DIR``. The release is
refused unless **every** release-check suite passed on **this exact commit**, with no uncommitted
changes. It also refuses to overwrite a release. The ZIP contains exactly the
files in the current commit, plus the synthetic dataset if it is present, a manifest, and
checksums. It is then extracted, and every file is checked.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Also refused inside the ZIP, in case one is ever committed by mistake
FORBIDDEN = re.compile(r"(^|/)(\.env(\..*)?|.*\.(pem|key|p12|db|db-wal|db-shm)|audit.*\.jsonl.*|__pycache__|node_modules|\.git)(/|$)")
ALLOWED = {".env.example"}
LIMITATIONS = [
    "The AI does not meet its requirements for blocking by itself, so its verdicts need approval by default. On seven "
    "attack tools that it had never seen, it detected 49.1% of flows on average (shared address) and none from three.",
    "It recognises only denial of service, port scans, brute force and DNS tunnels. False alarms were measured on "
    "only one real capture, similar to one used in training. Other networks may have many more.",
    "The rules do not detect Slow POST, scans split over many sources, slow password guessing, or floods inside one "
    "flow. Slowloris and DNS tunnels are only partly detected, and by default only raise alerts. Anyone who can forge "
    "addresses can get others blocked, unless anti-spoofing (off by default) stops them. When overloaded, the inline "
    "sensor lets extra packets pass without inspecting them.",
    "Not tested: physical network cards, production traffic, Wi-Fi AP, XDP, GPU, a live Kubernetes cluster, real "
    "reboots, recovery on another machine, x86-64, or operation for days. UNSW-NB15 and CIC-IDS2017 were not used.",
    "Runs on one node without failover. Scale-out workers do not work.",
    "No independent penetration test, no certification, no signature, no private security contact and no project "
    "licence. Distribution is BLOCKED until the owner chooses a licence, after legal advice.",
    "See docs/PRODUCTION_ACCEPTANCE_REPORT.md for the full list.",
]


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", ROOT, *args], check=True, capture_output=True, text=True).stdout.strip()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check_results(r: dict, head: str) -> str | None:
    """Why these results do not allow this commit to be released, or None."""
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    from run_tests import GROUPS, PASSED
    if r.get("group") != "release-check":
        return "these results are not from release-check"
    if r.get("commit") != head:
        return f"the results are for commit {str(r.get('commit'))[:12]}, but this is {head[:12]}"
    if r.get("uncommitted_changes") is not False:
        return "there were uncommitted changes during the tests"
    got = {x["suite"]: x["status"] for x in r.get("results", [])}
    if set(got) != set(GROUPS["release-check"]) or len(got) != len(r["results"]):
        return f"suites are missing or repeated: {sorted(set(GROUPS['release-check']) ^ set(got))}"
    bad = sorted(k for k, v in got.items() if v != PASSED)
    if bad or r.get("exit_code") != 0:
        return f"these suites did not pass: {bad}"
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=os.path.join(os.path.dirname(ROOT), "CogniSecure-backups"))
    ap.add_argument("--results", required=True, help="summary.json from run_tests.py release-check")
    a = ap.parse_args()
    with open(os.path.join(ROOT, "ngfw", "__init__.py")) as f:
        version = re.search(r'__version__ = "([^"]+)"', f.read()).group(1)
    name = f"CogniSecure-v{version}"
    out = os.path.join(os.path.abspath(a.out), f"{name}.zip")
    if os.path.commonpath([ROOT, os.path.abspath(a.out)]) == ROOT:
        sys.exit("refused: releases must be stored outside the repository")
    if os.path.realpath(git("rev-parse", "--show-toplevel")) != os.path.realpath(ROOT):
        sys.exit("refused: this folder is not the root of its own Git repository")
    if git("status", "--porcelain"):
        sys.exit("refused: commit or remove your changes first, so the release matches a commit")
    if any(os.path.exists(p) for p in (out, out + ".sha256", out[:-4] + ".manifest.json")):
        sys.exit(f"refused: {out} already exists. Releases are never overwritten; increase the version")

    files: dict[str, tuple[bytes, int]] = {}
    for line in git("ls-files", "-s", "-z").split("\0"):
        if not line:
            continue
        meta, path = line.split("\t", 1)
        mode, blob = meta.split()[:2]
        if mode not in ("100644", "100755"):
            sys.exit(f"refused: {path} is a link or submodule")
        data = subprocess.run(["git", "-C", ROOT, "cat-file", "blob", blob], check=True, capture_output=True).stdout
        files[path] = (data, 0o755 if mode == "100755" else 0o644)
    dataset = os.path.join(ROOT, "dataset")     # ignored by Git because of its size
    for d, _, names in os.walk(dataset):
        for n in names:
            if n != ".DS_Store":
                p = os.path.join(d, n)
                with open(p, "rb") as f:
                    files[os.path.relpath(p, ROOT).replace(os.sep, "/")] = (f.read(), 0o644)
    bad = [p for p in files if FORBIDDEN.search(p) and os.path.basename(p) not in ALLOWED]
    if bad:
        sys.exit(f"refused: these must not be in a release: {bad}")

    with open(a.results) as f:
        results = json.load(f)
    problem = check_results(results, git("rev-parse", "HEAD"))
    if problem:
        sys.exit(f"refused: {problem}")
    manifest = {
        "product": "CogniSecure", "version": version,
        "date": datetime.datetime.now(datetime.timezone.utc).date().isoformat(),
        "git_commit": git("rev-parse", "HEAD"), "git_tag": git("tag", "--points-at", "HEAD") or None,
        "commit_time": git("log", "-1", "--format=%cI"), "files": len(files),
        "includes_synthetic_dataset": any(p.startswith("dataset/") for p in files),
        "release_class": "ISOLATED-LAB VALIDATED - PRODUCTION VALIDATION INCOMPLETE",
        "test_status": {k: results[k] for k in ("group", "image_id", "commit", "results", "not_run")}, "known_limitations": LIMITATIONS,
        "excluded": "Git history, dependencies, caches, logs, runtime databases, secrets and keys",
    }
    files["RELEASE_MANIFEST.json"] = ((json.dumps(manifest, indent=1) + "\n").encode(), 0o644)
    files["SHA256SUMS"] = ("".join(f"{sha(d)}  {p}\n" for p, (d, _) in sorted(files.items())).encode(), 0o644)

    os.makedirs(os.path.dirname(out), exist_ok=True)
    stamp = datetime.datetime.fromisoformat(manifest["commit_time"]).timetuple()[:6]
    part = out + ".part"
    try:
        with zipfile.ZipFile(part, "w", zipfile.ZIP_DEFLATED) as z:
            for path, (data, mode) in sorted(files.items()):
                info = zipfile.ZipInfo(f"{name}/{path}", stamp)
                info.external_attr = (0o100000 | mode) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                z.writestr(info, data)
        # Extract a fresh copy and compare every file with its checksum
        with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(part) as z:
            if z.testzip():
                sys.exit("verification failed: the ZIP is damaged")
            z.extractall(tmp)
            base = os.path.join(tmp, name)
            with open(os.path.join(base, "SHA256SUMS")) as f:
                sums = dict(reversed(line.rstrip("\n").split("  ", 1)) for line in f)
            found = {os.path.relpath(os.path.join(d, n), base).replace(os.sep, "/")
                     for d, _, names in os.walk(base) for n in names} - {"SHA256SUMS"}
            if found != set(sums):
                sys.exit("verification failed: the extracted files do not match the list")
            for path, digest in sums.items():
                with open(os.path.join(base, path), "rb") as f:
                    if sha(f.read()) != digest:
                        sys.exit(f"verification failed: {path}")
        os.link(part, out)      # unlike rename, this fails if the release appeared meanwhile
    finally:
        if os.path.exists(part):
            os.unlink(part)
    with open(out, "rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    with open(out + ".sha256", "w") as f:
        f.write(f"{digest}  {os.path.basename(out)}\n")
    with open(out[:-4] + ".manifest.json", "w") as f:       # the same manifest as in the ZIP, plus its hash
        json.dump({**manifest, "archive": os.path.basename(out), "archive_sha256": digest}, f, indent=1)
        f.write("\n")
    print(f"Created {out}\nSHA-256 {digest}\nExtracted and verified {len(sums)} files from commit "
          f"{manifest['git_commit'][:12]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
