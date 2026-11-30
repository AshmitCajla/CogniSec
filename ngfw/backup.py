"""Backup and restore of durable state (SQLite), the audit log and the policy.

Archives are tar.gz files readable only by their owner. They contain password hashes, so store
them as carefully as a password database. Secrets supplied through the environment (JWT_SECRET,
NGFW_AUDIT_KEY) are never included: keep those separately, or restored audit logs cannot be
verified.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import sqlite3
import tarfile
import tempfile
import time

from . import __version__
from .audit import AuditLog
from .state.store import SQLiteStore

NAME = re.compile(r"cognisecure-backup-\d{8}-\d{6}(-\d+)?\.tar\.gz")
FILES = {"state.db", "audit.jsonl", "audit.jsonl.head", "policy.yaml"}
MAX_MEMBER = 20 * 1024 ** 3


class BackupError(RuntimeError):
    pass


def create(store, audit: AuditLog, policy_path: str, out_dir: str) -> str:
    if not isinstance(store, SQLiteStore):
        raise BackupError("built-in backup supports SQLite state; back up Redis with its own tools")
    os.makedirs(out_dir, mode=0o700, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    with tempfile.TemporaryDirectory(dir=out_dir) as tmp:
        store.backup(os.path.join(tmp, "state.db"))
        with audit._exclusive():            # the log and its head must match each other
            for suffix in ("", ".head"):
                if os.path.exists(audit.path + suffix):
                    with open(audit.path + suffix, "rb") as src, \
                            open(os.path.join(tmp, "audit.jsonl" + suffix), "wb") as dst:
                        while chunk := src.read(1 << 20):
                            dst.write(chunk)
        with open(policy_path, "rb") as src, open(os.path.join(tmp, "policy.yaml"), "wb") as dst:
            dst.write(src.read())
        names = sorted(os.listdir(tmp))
        manifest = {"product": "CogniSecure", "version": __version__, "created": time.time(),
                    "files": {n: _sha(os.path.join(tmp, n)) for n in names}}
        for i in range(100):
            path = os.path.join(out_dir, f"cognisecure-backup-{stamp}{f'-{i}' if i else ''}.tar.gz")
            try:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                break
            except FileExistsError:
                continue
        else:
            raise BackupError("too many backups in one second")
        try:
            with os.fdopen(fd, "wb") as raw, tarfile.open(fileobj=raw, mode="w:gz") as tar:
                data = json.dumps(manifest, indent=1).encode()
                info = tarfile.TarInfo("MANIFEST.json")
                info.size, info.mode = len(data), 0o600
                tar.addfile(info, io.BytesIO(data))
                for n in names:
                    tar.add(os.path.join(tmp, n), arcname=n)
            verify(path)        # a backup that cannot be read back is not a backup
        except Exception:
            os.unlink(path)
            raise
    return path


def _sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def _extract(path: str, dest: str) -> dict:
    """Unpack only the plain files we expect. Never trusts paths or links in the archive."""
    try:
        with tarfile.open(path, "r:gz") as tar:
            for m in tar:
                if not m.isfile() or m.name not in FILES | {"MANIFEST.json"} or m.size > MAX_MEMBER \
                        or os.path.exists(os.path.join(dest, m.name)):
                    raise BackupError(f"unexpected item in the backup: {m.name[:80]!r}")
                fd = os.open(os.path.join(dest, m.name), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, "wb") as out:
                    src = tar.extractfile(m)
                    while chunk := src.read(1 << 20):
                        out.write(chunk)
        with open(os.path.join(dest, "MANIFEST.json")) as f:
            manifest = json.load(f)
        files = dict(manifest["files"])
    except (tarfile.TarError, OSError, EOFError, ValueError, KeyError, TypeError) as e:
        raise BackupError(f"the backup is damaged or is not a CogniSecure backup: {e}") from e
    if "state.db" not in files or set(files) != set(os.listdir(dest)) - {"MANIFEST.json"}:
        raise BackupError("the backup's contents do not match its manifest")
    for name, digest in files.items():
        if _sha(os.path.join(dest, name)) != digest:
            raise BackupError(f"{name} in the backup is damaged")
    db = sqlite3.connect(os.path.join(dest, "state.db"))
    try:
        ok = db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        version = db.execute("PRAGMA user_version").fetchone()[0]
    except sqlite3.DatabaseError as e:
        raise BackupError(f"the database in the backup is damaged: {e}") from e
    finally:
        db.close()
    if not ok or version != 1:
        raise BackupError("the database in the backup is damaged or from an incompatible version")
    return manifest


def verify(path: str) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        return _extract(path, tmp)


def restore(path: str, state_path: str, audit_path: str, stamp: str | None = None) -> dict:
    """Restore state and audit log. **Stop CogniSecure first.**

    Everything is checked before anything changes, and current files are renamed, not deleted.
    The policy in the archive is for reference and is not applied automatically.
    """
    stamp = stamp or time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    targets = {"state.db": state_path, "audit.jsonl": audit_path, "audit.jsonl.head": audit_path + ".head"}
    for p in (state_path, audit_path):
        os.makedirs(os.path.dirname(os.path.abspath(p)), exist_ok=True)
    # extract beside the target, so the final renames are atomic on one filesystem
    with tempfile.TemporaryDirectory(dir=os.path.dirname(os.path.abspath(state_path))) as tmp:
        manifest = _extract(path, tmp)
        staged = []
        for name, target in targets.items():
            src = os.path.join(tmp, name)
            if os.path.exists(src):
                part = f"{target}.restoring"
                with open(src, "rb") as a, \
                        open(os.open(part, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "wb") as b:
                    while chunk := a.read(1 << 20):
                        b.write(chunk)
                staged.append((part, target))
        kept = []
        # old WAL files must never be applied to the restored database
        for old in (state_path, state_path + "-wal", state_path + "-shm", audit_path, audit_path + ".head"):
            if os.path.exists(old):
                os.rename(old, f"{old}.before-restore-{stamp}")
                kept.append(f"{old}.before-restore-{stamp}")
        for part, target in staged:
            os.rename(part, target)
    return {"restored": [t for _, t in staged], "previous_files": kept, "backup": manifest}


def listing(out_dir: str) -> list[dict]:
    if not os.path.isdir(out_dir):
        return []
    rows = [{"name": n, "size": os.path.getsize(os.path.join(out_dir, n)),
             "created": os.path.getmtime(os.path.join(out_dir, n))}
            for n in os.listdir(out_dir) if NAME.fullmatch(n)]
    return sorted(rows, key=lambda r: -r["created"])
