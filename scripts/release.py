"""Build a versioned, verified release ZIP outside the repository.

  python scripts/release.py [--out DIR] [--results FILE]

Refuses to run with uncommitted changes, or to overwrite a release. The ZIP contains exactly the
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
    "The AI model is trained on synthetic traffic. It misclassified 50 of 50 benign flows in a live lab, so its "
    "verdicts need approval by default.",
    "Rate-based rules do not detect slow attacks.",
    "Not tested: physical network cards, production traffic, public datasets, Wi-Fi AP, XDP, GPU, or a live "
    "Kubernetes cluster.",
    "Runs on one node without failover. Scale-out workers do not work.",
    "No independent penetration test, no certification and no project licence.",
    "See docs/PRODUCTION_ACCEPTANCE_REPORT.md for the full list.",
]


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", ROOT, *args], check=True, capture_output=True, text=True).stdout.strip()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=os.path.join(os.path.dirname(ROOT), "CogniSecure-backups"))
    ap.add_argument("--results", help="saved summary from scripts/security_test.sh")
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
    if os.path.exists(out) or os.path.exists(out + ".sha256"):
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

    results = "Not recorded. Run scripts/security_test.sh and pass its summary with --results."
    if a.results:
        with open(a.results) as f:
            results = [x for x in f.read().splitlines() if x.strip()]
    manifest = {
        "product": "CogniSecure", "version": version,
        "date": datetime.datetime.now(datetime.timezone.utc).date().isoformat(),
        "git_commit": git("rev-parse", "HEAD"), "git_tag": git("tag", "--points-at", "HEAD") or None,
        "commit_time": git("log", "-1", "--format=%cI"), "files": len(files),
        "includes_synthetic_dataset": any(p.startswith("dataset/") for p in files),
        "test_status": results, "known_limitations": LIMITATIONS,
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
    print(f"Created {out}\nSHA-256 {digest}\nExtracted and verified {len(sums)} files from commit "
          f"{manifest['git_commit'][:12]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
