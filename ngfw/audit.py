"""Tamper-evident audit trail (hash-chained JSON lines).

Each record stores the hash of the previous one, so editing or deleting a line breaks the chain.

* With a key (``NGFW_AUDIT_KEY``), hashes are HMAC-SHA256. Someone who can write the file but does
  not have the key cannot rebuild a valid chain. Without one the chain is plain SHA-256: it shows
  accidental damage and simple edits, but not a full rewrite. ``verify()`` reports which applies.
* A ``.head`` file records the count and last hash after every append (authenticated when keyed),
  so cutting records off the end is detected. Someone who can restore *both* files to an earlier
  genuine state is not detected; forward records to a SIEM to cover that.
* Writers on one machine take a file lock, so processes sharing the file cannot fork the chain.
* If a record cannot be written (for example, the disk is full), it waits in memory, in order, and
  is written once writing works again. ``status()`` shows this and readiness fails. Records are
  lost if the process stops first, or beyond ``BACKLOG`` records; the number lost is written to the
  log as its own record.
* A partial last line left by a crash is moved to a ``.torn`` file rather than blocking startup.

A log written without a key must be archived before a key is enabled; verification would
otherwise fail at the first unkeyed record.
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import hmac
import json
import logging
import os
import threading
import time
from collections import deque

log = logging.getLogger("ngfw.audit")

GENESIS = "0" * 64
BACKLOG = 20_000


def _key(key: str | None) -> bytes:
    return (key if key is not None else os.getenv("NGFW_AUDIT_KEY", "")).encode()


def _digest(key: bytes, text: str) -> str:
    if key:
        return hmac.new(key, text.encode(), hashlib.sha256).hexdigest()
    return hashlib.sha256(text.encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str, key: str | None = None):
        self.path = path
        self.key = _key(key)
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.lock = threading.RLock()
        self.prev = GENESIS
        self.count = 0
        self._offset = 0
        self.errors = 0             # writes that failed
        self.lost = 0               # records dropped because the backlog was full
        self.write_error: str | None = None
        self.backlog: deque = deque()
        self._head_behind = False   # records are written, but the .head file is not up to date yet
        with self._exclusive():
            self._catch_up(repair=True)
            if self.count and not os.path.exists(path + ".head"):
                self._write_head()      # log from a version that had no head file

    @contextlib.contextmanager
    def _exclusive(self):
        with self.lock, open(self.path + ".lock", "a") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    def _catch_up(self, repair: bool = False) -> None:
        """Read records appended since we last looked, including those from other processes."""
        if not os.path.exists(self.path):
            return
        with open(self.path, "rb") as f:
            f.seek(self._offset)
            for line in f:
                if not line.endswith(b"\n"):
                    if repair:
                        self._set_aside(line)
                    return
                if line.strip():
                    try:
                        self.prev = json.loads(line)["hash"]
                    except (ValueError, KeyError, TypeError):
                        log.error("audit log is damaged at record %d; run verification", self.count + 1)
                    self.count += 1
                self._offset += len(line)

    def _set_aside(self, line: bytes) -> None:
        with open(f"{self.path}.torn-{int(time.time())}", "ab") as out:
            out.write(line)
        os.truncate(self.path, self._offset)
        log.error("moved an incomplete final audit record to a .torn file (interrupted write)")

    def _head(self, count: int, last: str) -> dict:
        return {"count": count, "hash": last, "mac": _digest(self.key, f"head:{count}:{last}")}

    def _write_head(self) -> None:
        tmp = self.path + ".head.tmp"
        with open(os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w") as f:
            json.dump(self._head(self.count, self.prev), f)
        os.replace(tmp, self.path + ".head")

    def append(self, record: dict) -> str:
        """Write a record and return its hash, or "" if it had to wait in memory."""
        with self.lock:
            # normalise now, so the record cannot change while it waits
            self.backlog.append(json.loads(json.dumps(record, default=str)))
            if len(self.backlog) > BACKLOG:
                self.backlog.popleft()
                self.lost += 1
            return self.flush()

    def flush(self) -> str:
        """Try to write everything that is waiting. Returns the last hash, or "" on failure."""
        with self.lock:
            if not self.backlog and not self.lost and not self._head_behind:
                return ""
            try:
                with self._exclusive():
                    self._catch_up(repair=True)
                    if self.lost:       # record the gap first: it came before everything still waiting
                        lost = self.lost
                        self._write({"type": "audit_gap", "severity": "critical", "ts": time.time(), "lost_records": lost,
                                     "rationale": f"{lost} audit record(s) were lost while the log could not be written"})
                        self.lost -= lost
                        self._update_head()
                    h = self.prev
                    while self.backlog:
                        h = self._write(self.backlog[0])
                        # It is in the log now, so it must never be written again, even if the next
                        # step fails. (On a full disk, the small .head file can fail by itself.)
                        self.backlog.popleft()
                        self._update_head()
                    if self._head_behind:
                        self._update_head()
                if self.write_error:
                    log.warning("the audit log can be written again")
                self.write_error = None
                return h
            except OSError as e:
                self.errors += 1
                if self.write_error is None:
                    log.critical("AUDIT LOG CANNOT BE WRITTEN; records are waiting in memory: %s", e)
                self.write_error = f"{type(e).__name__}: {e}"
                return ""

    def _write(self, record: dict) -> str:
        h = _digest(self.key, self.prev + json.dumps(record, sort_keys=True))
        line = (json.dumps({"prev": self.prev, "hash": h, "record": record}) + "\n").encode()
        fd = os.open(self.path, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
        try:
            done = 0
            while done < len(line):
                done += os.write(fd, line[done:])
        except OSError:
            os.ftruncate(fd, self._offset)      # never leave part of a record behind
            raise
        finally:
            os.close(fd)
        self._offset += len(line)
        self.prev = h
        self.count += 1
        return h

    def _update_head(self) -> None:
        self._head_behind = True
        self._write_head()
        self._head_behind = False

    def status(self) -> dict:
        return {"healthy": self.write_error is None and not self.lost, "error": self.write_error,
                "waiting": len(self.backlog), "lost": self.lost, "failed_writes": self.errors}

    def find(self, key: str, value: str) -> dict | None:
        return next((r for r in self._iter() if str(r["record"].get(key)) == value), None)

    def _iter(self):
        if not os.path.exists(self.path):
            return
        with open(self.path) as f:
            for line in f:
                try:
                    rec = json.loads(line)
                    if isinstance(rec.get("record"), dict):
                        yield rec
                except (ValueError, AttributeError):
                    continue        # verify() is what reports damage

    def search(self, text: str = "", kind: str = "", limit: int = 200) -> list[dict]:
        """Newest matching records first."""
        text = text.lower()
        out: deque = deque(maxlen=max(1, min(limit, 10000)))
        for rec in self._iter():
            r = rec["record"]
            if (not kind or r.get("type") == kind) and (not text or text in json.dumps(r).lower()):
                out.append({**r, "hash": rec["hash"]})
        return list(out)[::-1]

    @staticmethod
    def verify(path: str, key: str | None = None) -> dict:
        k = _key(key)
        prev, n = GENESIS, 0

        def bad(reason: str, line: int | None = None) -> dict:
            return {"valid": False, "broken_at_line": line, "records_checked": n, "reason": reason,
                    "keyed": bool(k)}

        with contextlib.ExitStack() as stack:
            if os.path.exists(path + ".lock"):      # do not read halfway through an append
                lk = stack.enter_context(open(path + ".lock"))
                fcntl.flock(lk, fcntl.LOCK_SH)
            if os.path.exists(path):
                with open(path) as f:
                    for i, line in enumerate(f, 1):
                        try:
                            rec = json.loads(line)
                            body = json.dumps(rec["record"], sort_keys=True)
                            ok = rec["prev"] == prev and hmac.compare_digest(_digest(k, prev + body), rec["hash"])
                        except (ValueError, KeyError, TypeError):
                            return bad("unreadable record", i)
                        if not ok:
                            return bad("record altered, removed, reordered, or written with another key", i)
                        prev, n = rec["hash"], n + 1
            head = None
            if os.path.exists(path + ".head"):
                try:
                    with open(path + ".head") as f:
                        head = json.load(f)
                    mac = _digest(k, f"head:{head['count']}:{head['hash']}")
                    if not hmac.compare_digest(mac, head["mac"]):
                        return bad("head file altered, or written with another key")
                except (ValueError, KeyError, TypeError):
                    return bad("head file unreadable")
                # One record may follow the head: a crash between the two writes. Never fewer.
                if n < head["count"]:
                    return bad(f"{head['count'] - n} record(s) missing from the end")
                if n == head["count"] and prev != head["hash"]:
                    return bad("last record does not match the head file")
            elif n:
                return bad("head file missing, so records removed from the end cannot be ruled out")
        return {"valid": True, "records_checked": n, "head": prev, "keyed": bool(k)}
