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
from .audit import AuditLog, segments
from .state.store import RESTORING, SCHEMA, SQLiteStore

NAME = re.compile(r"cognisecure-backup-\d{8}-\d{6}(-\d+)?(-scheduled)?\.tar\.gz")
FILES = re.compile(r"state\.db|audit\.jsonl(\.head|\.\d{6})?|policy\.yaml|MANIFEST\.json")
MAX_MEMBER = 20 * 1024 ** 3


class BackupError(RuntimeError):
    pass


def create(store, audit: AuditLog, policy_path: str, out_dir: str, scheduled: bool = False) -> str:
    """Create and verify a backup. Only ``scheduled`` ones may later be deleted automatically."""
    if not isinstance(store, SQLiteStore):
        raise BackupError("built-in backup supports SQLite state; back up Redis with its own tools")
    os.makedirs(out_dir, mode=0o700, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    with tempfile.TemporaryDirectory(dir=out_dir) as tmp:
        store.backup(os.path.join(tmp, "state.db"))
        with audit._exclusive():            # the log's files and its head must match each other
            base = os.path.basename(audit.path)
            closed = list(segments(audit.path).values())     # these never change again, so copy them afterwards
            for path in (audit.path, audit.path + ".head"):
                if os.path.exists(path):
                    _copy(path, os.path.join(tmp, "audit.jsonl" + os.path.basename(path)[len(base):]))
        for path in closed:
            _copy(path, os.path.join(tmp, "audit.jsonl" + os.path.basename(path)[len(base):]))
        with open(policy_path, "rb") as src, open(os.path.join(tmp, "policy.yaml"), "wb") as dst:
            dst.write(src.read())
        names = sorted(os.listdir(tmp))
        manifest = {"product": "CogniSecure", "version": __version__, "created": time.time(),
                    "files": {n: _sha(os.path.join(tmp, n)) for n in names}}
        for i in range(100):
            path = os.path.join(out_dir, f"cognisecure-backup-{stamp}{f'-{i}' if i else ''}"
                                f"{'-scheduled' if scheduled else ''}.tar.gz")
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


def _copy(src: str, dst: str) -> None:
    """Copy into a new private file, and make sure that it has reached the disk."""
    with open(src, "rb") as a, open(os.open(dst, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "wb") as b:
        while chunk := a.read(1 << 20):
            b.write(chunk)
        b.flush()
        os.fsync(b.fileno())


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
                if not m.isfile() or not FILES.fullmatch(m.name) or m.size > MAX_MEMBER \
                        or os.path.exists(os.path.join(dest, m.name)):
                    raise BackupError(f"unexpected item in the backup: {m.name[:80]!r}")
                fd = os.open(os.path.join(dest, m.name), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, "wb") as out:
                    src = tar.extractfile(m)
                    while src and (chunk := src.read(1 << 20)):     # never None: m.isfile() was checked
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
    if not ok or not 1 <= version <= SCHEMA:    # an older schema is upgraded when it is next opened
        raise BackupError("the database in the backup is damaged or from an incompatible version")
    return manifest


def verify(path: str) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        return _extract(path, tmp)


def restore(path: str, state_path: str, audit_path: str, stamp: str | None = None) -> dict:
    """Restore state and audit log. **Stop CogniSecure first.**

    Everything is checked before anything changes, and current files are renamed, not deleted.
    If it is interrupted while files are being swapped, a marker stops CogniSecure from starting
    (perhaps with an empty database) until a restore has finished. Running it again is safe.
    Restoring never reduces safety: an emergency stop that is on now (or cannot be read) stays on,
    and every sign-in, access session and JIT grant ends, so revoked access cannot come back.
    The policy in the archive is for reference and is not applied automatically.
    """
    stamp = stamp or time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    marker = state_path + RESTORING
    for p in (state_path, audit_path):
        os.makedirs(os.path.dirname(os.path.abspath(p)), exist_ok=True)
    # extract beside the target, so the final renames are atomic on one filesystem
    with tempfile.TemporaryDirectory(dir=os.path.dirname(os.path.abspath(state_path))) as tmp:
        manifest = _extract(path, tmp)
        stopped = _marker_says_stopped(marker) or _emergency_stop_on(state_path)
        _make_safe(os.path.join(tmp, "state.db"), stopped)
        staged = []
        for name in sorted(manifest["files"], reverse=True):
            if name != "policy.yaml":
                target = state_path if name == "state.db" else audit_path + name[len("audit.jsonl"):]
                _copy(os.path.join(tmp, name), f"{target}.restoring")
                staged.append((f"{target}.restoring", target))
        # From here until the marker is removed, CogniSecure will not start.
        _write_marker(marker, stopped)
        kept = []
        # Old WAL files must never be applied to the restored database, and old log files must not
        # be mixed with restored ones.
        for old in (state_path, state_path + "-wal", state_path + "-shm", audit_path, audit_path + ".head",
                    *segments(audit_path).values()):
            if os.path.exists(old):
                aside = _unused(f"{old}.before-restore-{stamp}")
                os.rename(old, aside)
                kept.append(aside)
        for part, target in staged:
            os.rename(part, target)
        for p in (state_path, audit_path):
            _sync_folder(p)
        os.unlink(marker)
        _sync_folder(marker)
    return {"restored": [t for _, t in staged], "previous_files": kept, "backup": manifest,
            "emergency_stop": stopped}


def _unused(path: str) -> str:
    """Never overwrite anything kept earlier."""
    return next(p for p in (path, *(f"{path}-{i}" for i in range(1, 10_000))) if not os.path.exists(p))


def _sync_folder(path: str) -> None:
    fd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _marker_says_stopped(marker: str) -> bool:
    """Whether the stop was on before an interrupted restore. If that cannot be read, it was."""
    if not os.path.exists(marker):
        return False
    try:
        with open(marker) as f:
            return json.load(f)["stopped"] is not False
    except (OSError, ValueError, KeyError, TypeError):
        return True


def stop_during_restore(state_path: str) -> bool:
    """Record an emergency stop while the database cannot be opened. False if no restore is unfinished."""
    marker = state_path + RESTORING
    if not os.path.exists(marker):
        return False
    _write_marker(marker, True)
    return True


def _write_marker(marker: str, stopped: bool) -> None:
    with open(os.open(marker + ".tmp", os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w") as f:
        json.dump({"stopped": stopped, "written": time.time()}, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(marker + ".tmp", marker)
    _sync_folder(marker)


def _emergency_stop_on(state_path: str) -> bool:
    """True if the current state has the stop on. A database we cannot read counts as on."""
    if not os.path.exists(state_path):
        return False
    try:        # an ordinary connection, because a read-only one cannot recover a write-ahead log
        db = sqlite3.connect(state_path, timeout=10)
        try:
            row = db.execute("SELECT v FROM kv WHERE ns='settings' AND k='enforcement'").fetchone()
        finally:
            db.close()
        return bool(row and json.loads(row[0]).get("suspended"))
    except (sqlite3.Error, ValueError, AttributeError):
        return True


def _make_safe(db_path: str, stopped: bool) -> None:
    """Edit the unpacked copy before it is installed."""
    db = sqlite3.connect(db_path)
    try:
        db.execute("PRAGMA journal_mode=DELETE")    # no side files: only state.db is installed
        with db:
            db.execute("DELETE FROM kv WHERE ns IN ('sessions', 'zt_sessions', 'zt_grants', 'mfa_pending')")
            if stopped:
                db.execute("INSERT INTO kv VALUES ('settings', 'enforcement', ?, NULL) "
                           "ON CONFLICT(ns, k) DO UPDATE SET v=excluded.v, exp=NULL", (json.dumps({"suspended": True}),))
    except sqlite3.Error as e:
        raise BackupError(f"the backup's database could not be prepared: {e}") from e
    finally:
        db.close()


def listing(out_dir: str) -> list[dict]:
    if not os.path.isdir(out_dir):
        return []
    rows = [{"name": n, "size": os.path.getsize(os.path.join(out_dir, n)),
             "created": os.path.getmtime(os.path.join(out_dir, n)), "scheduled": n.endswith("-scheduled.tar.gz")}
            for n in os.listdir(out_dir) if NAME.fullmatch(n)]
    return sorted(rows, key=lambda r: -r["created"])
