"""Model integrity: check every file's hash *before* it is loaded.

``.joblib`` files are pickles, and unpickling a tampered file can run code. ``MANIFEST.json``
records a SHA-256 for each file. Set ``NGFW_MODEL_DIGEST`` to the manifest's own digest (shown by
``python -m ngfw.models.integrity <dir>``) to also detect someone replacing files *and* manifest.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import time

from ..data.schema import ATTACK_CLASSES, SEQ_CHANNELS, SEQ_LEN, TABULAR_FEATURES

MANIFEST = "MANIFEST.json"
SUFFIXES = (".pt", ".joblib", ".onnx", ".data")


class ModelIntegrityError(RuntimeError):
    """The model is incomplete, altered, or built for a different feature schema."""


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _files(path: str) -> list[str]:
    return sorted(os.path.relpath(os.path.join(d, f), path).replace(os.sep, "/")
                  for d, _, names in os.walk(path) for f in names if f.endswith(SUFFIXES))


def schema_digest() -> str:
    spec = [TABULAR_FEATURES, ATTACK_CLASSES, SEQ_LEN, SEQ_CHANNELS]
    return hashlib.sha256(json.dumps(spec).encode()).hexdigest()


def write_manifest(path: str) -> dict:
    files = {f: _sha256(os.path.join(path, f)) for f in _files(path)}
    version = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()[:12]
    m = {"model_version": version, "created": int(time.time()), "schema": schema_digest(), "files": files}
    tmp = os.path.join(path, MANIFEST + ".tmp")
    with open(tmp, "w") as f:
        json.dump(m, f, indent=1, sort_keys=True)
        f.write("\n")
    os.replace(tmp, os.path.join(path, MANIFEST))
    return m


def manifest_digest(path: str) -> str:
    return _sha256(os.path.join(path, MANIFEST))


def verify_model(path: str) -> dict:
    mp = os.path.join(path, MANIFEST)
    if not os.path.isfile(mp):
        raise ModelIntegrityError(
            f"{mp} is missing, so these files cannot be verified. If you trust where they came from, "
            f"create it with: python -m ngfw.models.integrity {path} --write")
    want = os.getenv("NGFW_MODEL_DIGEST", "").strip().lower()
    if want and not hmac.compare_digest(want, manifest_digest(path)):
        raise ModelIntegrityError("the model manifest does not match NGFW_MODEL_DIGEST")
    try:
        with open(mp) as f:
            m = json.load(f)
        files = dict(m["files"])
    except (ValueError, KeyError, TypeError) as e:
        raise ModelIntegrityError(f"the model manifest is unreadable: {e}") from e
    if m.get("schema") != schema_digest():
        raise ModelIntegrityError("the model was built for a different feature schema; retrain it")
    present = _files(path)
    if set(present) != set(files):
        raise ModelIntegrityError(f"model files differ from the manifest: missing={sorted(set(files) - set(present))} "
                                  f"unexpected={sorted(set(present) - set(files))}")
    for name, digest in files.items():
        if not hmac.compare_digest(_sha256(os.path.join(path, name)), str(digest)):
            raise ModelIntegrityError(f"{name} has been altered")
    return m


def main() -> int:
    args = [a for a in sys.argv[1:] if a != "--write"]
    path = args[0] if args else "artifacts/model"
    if "--write" in sys.argv:
        write_manifest(path)
    try:
        m = verify_model(path)
    except ModelIntegrityError as e:
        print(f"FAILED: {e}")
        return 1
    print(f"OK: model {m['model_version']}, {len(m['files'])} files verified")
    print(f"NGFW_MODEL_DIGEST={manifest_digest(path)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
