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
* **Rotation:** once the file reaches ``NGFW_AUDIT_MAX_MB`` (100 by default; 0 turns it off), it is
  renamed to ``<name>.000001``, then ``.000002`` and so on, and a new file begins. It is still *one*
  chain: each new file starts with a chained record giving its number and how many records came
  before. Nothing is ever deleted, and a missing file fails verification. If old files have been
  moved to an archive, ``verify(partial=True)`` checks the rest and says that it is not complete.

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
import re
import threading
import time
from collections import deque

log = logging.getLogger("ngfw.audit")

GENESIS = "0" * 64
BACKLOG = 20_000


def _key(key: str | None) -> bytes:
    return (key if key is not None else os.getenv("NGFW_AUDIT_KEY", "")).encode()


def max_bytes() -> int:
    raw = os.getenv("NGFW_AUDIT_MAX_MB", "100")
    try:
        mb = float(raw)
    except ValueError:
        mb = -1
    if mb != 0 and not 1 <= mb <= 100_000:
        raise ValueError(f"NGFW_AUDIT_MAX_MB must be 0 (no rotation) or from 1 to 100000, not {raw!r}")
    return int(mb * 1_000_000)


def segments(path: str) -> dict[int, str]:
    """Closed (renamed) files, by number."""
    folder, name = os.path.split(path)
    found = {}
    for n in os.listdir(folder or "."):
        m = re.fullmatch(re.escape(name) + r"\.(\d{6})", n)
        if m:
            found[int(m[1])] = os.path.join(folder, n)
    return dict(sorted(found.items()))


def _start(path: str) -> tuple[int, int, str] | None:
    """(number, records before, previous hash), from the first record of a file after the first."""
    try:
        with open(path) as f:
            first = json.loads(f.readline())
        r = first["record"]
        if r["type"] == "audit_segment":
            return int(r["segment"]), int(r["records_before"]), str(first["prev"])
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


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
        self.segment = 1            # the number that the current file will get when it is closed
        self.max_bytes = max_bytes()
        self.errors = 0             # writes that failed
        self.lost = 0               # records dropped because the backlog was full
        self.write_error: str | None = None
        self.backlog: deque = deque()
        self._head_behind = False   # records are written, but the .head file is not up to date yet
        with self._exclusive():
            self._begin()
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

    def _closed(self, n: int) -> str:
        return f"{self.path}.{n:06d}"

    def _begin(self) -> None:
        """Start from the newest file that says where it is in the chain, not from the beginning."""
        closed = segments(self.path)
        for file in [self.path, *reversed(closed.values())]:
            found = _start(file)
            if found and (file == self.path and found[0] > max(closed, default=0) or closed.get(found[0]) == file):
                self.segment, self.count, self.prev = found
                return
        self.segment = min(closed, default=1)

    def _catch_up(self, repair: bool = False) -> None:
        """Read records appended since we last looked, including those from other processes."""
        while os.path.exists(self._closed(self.segment)):       # our file has since been closed
            self._read(self._closed(self.segment), repair=False)
            self.segment += 1
            self._offset = 0
        self._read(self.path, repair)

    def _read(self, path: str, repair: bool) -> None:
        if not os.path.exists(path):
            return
        with open(path, "rb") as f:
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
        if self.max_bytes and self._offset >= self.max_bytes:
            # One rename, under the lock. A crash before or after it leaves a complete chain. The
            # name cannot exist already, because _catch_up has just moved past every closed file.
            os.rename(self.path, self._closed(self.segment))
            self.segment += 1
            self._offset = 0
        if self._offset == 0 and self.segment > 1:
            self._put({"type": "audit_segment", "segment": self.segment, "records_before": self.count,
                       "ts": time.time()})
        return self._put(record)

    def _put(self, record: dict) -> str:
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
                "waiting": len(self.backlog), "lost": self.lost, "failed_writes": self.errors,
                "closed_files": self.segment - 1}

    def open_all(self, stack: contextlib.ExitStack) -> list:
        """Open every file, oldest first. They stay readable even if the log is rotated."""
        return [stack.enter_context(open(p, "rb")) for p in (*segments(self.path).values(), self.path)
                if os.path.exists(p)]

    def find(self, key: str, value: str) -> dict | None:
        with contextlib.ExitStack() as stack:
            with self._exclusive():
                files = self.open_all(stack)
            return next((r for f in reversed(files) for r in self._records(f)
                         if str(r["record"].get(key)) == value), None)

    def _iter(self):
        """Every record, oldest first, from every file."""
        with contextlib.ExitStack() as stack:
            with self._exclusive():
                files = self.open_all(stack)
            for f in files:
                yield from self._records(f)

    @staticmethod
    def _records(f):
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
        want, out = max(1, min(limit, 10000)), []
        with contextlib.ExitStack() as stack:
            with self._exclusive():
                files = self.open_all(stack)
            for f in reversed(files):       # newest file first, so old ones are read only if needed
                found: deque = deque(maxlen=want - len(out))
                for rec in self._records(f):
                    r = rec["record"]
                    if (not kind or r.get("type") == kind) and (not text or text in json.dumps(r).lower()):
                        found.append({**r, "hash": rec["hash"]})
                out += list(found)[::-1]
                if len(out) >= want:
                    break
        return out

    @staticmethod
    def verify(path: str, key: str | None = None, partial: bool = False) -> dict:
        k = _key(key)
        prev, n, before = GENESIS, 0, 0
        where, missing = os.path.basename(path), []

        def bad(reason: str, line: int | None = None) -> dict:
            return {"valid": False, "broken_at_line": line, "file": where, "records_checked": n - before,
                    "reason": reason, "keyed": bool(k), "complete": False, "missing_files": missing}

        with contextlib.ExitStack() as stack:
            if os.path.exists(path + ".lock"):      # do not read halfway through an append
                lk = stack.enter_context(open(path + ".lock"))
                fcntl.flock(lk, fcntl.LOCK_SH)
            closed = segments(path) if os.path.isdir(os.path.dirname(path) or ".") else {}
            current = _start(path)
            last = max(max(closed, default=0), current[0] - 1 if current else 0)
            missing = [i for i in range(1, last + 1) if i not in closed]
            first = max(missing, default=0) + 1         # everything from here on is present
            if missing:
                names = ", ".join(f"{os.path.basename(path)}.{i:06d}" for i in missing[:5])
                if not partial:
                    return bad(f"{len(missing)} earlier log file(s) missing: {names}. If they were archived on purpose, "
                               "verify them with their archive, or use a partial check")
                begin = _start(closed.get(first, path))
                if begin is None or begin[0] != first:
                    return bad("the first remaining file does not say where it belongs in the chain")
                _, before, prev = begin         # checked below: the first record's hash covers both
                n = before
            for number in range(first, last + 2):
                file = closed.get(number, path)
                where = os.path.basename(file)
                if not os.path.exists(file):
                    continue
                with open(file) as f:
                    for i, line in enumerate(f, 1):
                        try:
                            rec = json.loads(line)
                            body = json.dumps(rec["record"], sort_keys=True)
                            ok = rec["prev"] == prev and hmac.compare_digest(_digest(k, prev + body), rec["hash"])
                        except (ValueError, KeyError, TypeError):
                            return bad("unreadable record", i)
                        if not ok:
                            return bad("record altered, removed, reordered, or written with another key", i)
                        if i == 1 and number > 1 and (rec["record"].get("segment"), rec["record"].get(
                                "records_before")) != (number, n):
                            return bad("this file is in the wrong place in the chain", i)
                        prev, n = rec["hash"], n + 1
            where = os.path.basename(path) + ".head"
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
        return {"valid": True, "records_checked": n - before, "head": prev, "keyed": bool(k), "files": last + 1 - len(missing),
                "complete": not missing, "missing_files": missing}
