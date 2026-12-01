"""Shared state store.

The single-process prototype kept firewall rules, Zero Trust sessions, JIT grants and UEBA
profiles in Python dicts, so only one instance could run. This module puts that state behind
an interface with two backends:

* ``MemoryStore``  - the original in-process behaviour (default, no dependencies).
* ``RedisStore``   - shared across every worker and gateway, so the AI tier scales out and any
  worker can serve dashboard reads or program enforcement. Rules and grants carry native Redis
  TTLs, so expiry happens even if the process that created them is gone.

The interface is deliberately small (hashes, sorted-sets-by-expiry, atomic counters, pub/sub)
so both backends are simple and the pipeline does not care which is in use.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from typing import Iterable


class StateStore:
    def hset(self, ns: str, key: str, value: dict, ttl: int | None = None) -> None: ...
    def hget(self, ns: str, key: str) -> dict | None: ...
    def hdel(self, ns: str, key: str) -> bool: ...
    def hvals(self, ns: str) -> list[dict]: ...
    def hlen(self, ns: str) -> int: ...
    def expire_due(self, ns: str) -> int: ...
    def sweep(self) -> int: ...     # delete expired records in every namespace
    def claim(self, ns: str, key: str, ttl: int) -> bool: ...      # True for only one caller, in any process
    def incr(self, ns: str, key: str, by: int = 1) -> int: ...
    def counters(self, ns: str) -> dict[str, int]: ...
    def publish(self, channel: str, message: dict) -> None: ...
    def subscribe(self, channel: str) -> Iterable[dict]: ...


class MemoryStore(StateStore):
    def __init__(self) -> None:
        self._h: dict[str, dict[str, tuple[dict, float | None]]] = {}
        self._c: dict[str, dict[str, int]] = {}
        self._subs: list[tuple[str, list]] = []
        self._lock = threading.RLock()

    def hset(self, ns, key, value, ttl=None):
        with self._lock:
            self._h.setdefault(ns, {})[key] = (value, time.time() + ttl if ttl else None)

    def hget(self, ns, key):
        with self._lock:
            v = self._h.get(ns, {}).get(key)
            if not v:
                return None
            val, exp = v
            if exp and time.time() > exp:
                del self._h[ns][key]
                return None
            return val

    def hdel(self, ns, key):
        with self._lock:
            return self._h.get(ns, {}).pop(key, None) is not None

    def hvals(self, ns):
        with self._lock:
            now = time.time()
            return [val for val, exp in list(self._h.get(ns, {}).values()) if not exp or now <= exp]

    def hlen(self, ns):
        return len(self.hvals(ns))

    def expire_due(self, ns):
        with self._lock:
            now, dead = time.time(), []
            for k, (_, exp) in list(self._h.get(ns, {}).items()):
                if exp and now > exp:
                    dead.append(k)
            for k in dead:
                del self._h[ns][k]
            return len(dead)

    def sweep(self):
        with self._lock:
            return sum(self.expire_due(ns) for ns in list(self._h))

    def claim(self, ns, key, ttl):
        with self._lock:
            if self.hget(ns, key) is not None:
                return False
            self.hset(ns, key, {"claimed": True}, ttl)
            return True

    def incr(self, ns, key, by=1):
        with self._lock:
            d = self._c.setdefault(ns, {})
            d[key] = d.get(key, 0) + by
            return d[key]

    def counters(self, ns):
        with self._lock:
            return dict(self._c.get(ns, {}))

    def publish(self, channel, message):
        with self._lock:
            for ch, q in self._subs:
                if ch == channel:
                    q.append(message)

    def subscribe(self, channel):
        q: list = []
        with self._lock:
            self._subs.append((channel, q))
        while True:
            if q:
                yield q.pop(0)
            else:
                time.sleep(0.1)


class SchemaError(RuntimeError):
    """The database cannot be opened safely by this version."""


# Schema changes, in order. Each runs in one transaction, after a copy of the database is made.
MIGRATIONS: dict[int, list[str]] = {
    2: ["CREATE INDEX IF NOT EXISTS kv_exp ON kv (exp) WHERE exp IS NOT NULL"],    # quicker expiry sweeps
}
SCHEMA = 2
RESTORING = ".restore-in-progress"


class SQLiteStore(MemoryStore):
    """Durable single-node store (one file, no server). Safe across processes on one machine.

    Rules, trust, users and approvals survive a restart. Publish/subscribe stays in-process.
    """

    def __init__(self, path: str) -> None:
        super().__init__()
        self.path = path
        if os.path.exists(path + RESTORING):    # opening it now could create an empty database, with no rules
            raise SchemaError(f"a restore to {path} was interrupted. Run the restore again, before starting CogniSecure")
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        # create with owner-only permission before SQLite writes password hashes into it
        os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        os.chmod(path, 0o600)
        self._db = sqlite3.connect(path, timeout=10, check_same_thread=False, isolation_level=None)
        self.migrated_from: str | None = None
        try:
            version = self._version()       # before anything is written
            if version > SCHEMA:
                raise SchemaError(f"{path} was made by a newer version (schema {version}; this version supports up to "
                                  f"{SCHEMA}). Use that version, or restore an older backup. Nothing was changed")
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=FULL")
            if version < SCHEMA:
                self._migrate()
        except BaseException:
            self._db.close()
            raise

    def _version(self) -> int:
        return self._db.execute("PRAGMA user_version").fetchone()[0]

    def _migrate(self) -> None:
        """Create or upgrade the schema. If a step fails, the database is left as it was."""
        if self._db.execute("SELECT 1 FROM sqlite_master WHERE name='kv'").fetchone():
            stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
            copy = f"{self.path}.before-schema-{SCHEMA}-{stamp}-{uuid.uuid4().hex[:8]}"
            self.backup(copy)               # if this fails (for example, the disk is full), nothing changes
            self.migrated_from = copy
        self._db.execute("BEGIN IMMEDIATE")     # other processes wait here, then find it already done
        try:
            version = self._version()
            if version > SCHEMA:
                raise SchemaError(f"{self.path} was upgraded to schema {version} by another process")
            self._db.execute("CREATE TABLE IF NOT EXISTS kv (ns TEXT, k TEXT, v TEXT NOT NULL, exp REAL, "
                             "PRIMARY KEY (ns, k))")
            self._db.execute("CREATE TABLE IF NOT EXISTS ctr (ns TEXT, k TEXT, n INTEGER NOT NULL, "
                             "PRIMARY KEY (ns, k))")
            for target in range(max(version, 1) + 1, SCHEMA + 1):
                for sql in MIGRATIONS[target]:
                    self._db.execute(sql)
            self._db.execute(f"PRAGMA user_version={SCHEMA}")       # part of the same transaction
            self._db.execute("COMMIT")
        except BaseException:
            self._db.execute("ROLLBACK")
            raise

    def _q(self, sql: str, args: tuple = ()):
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    def hset(self, ns, key, value, ttl=None):
        self._q("INSERT INTO kv VALUES (?,?,?,?) ON CONFLICT(ns,k) DO UPDATE SET v=excluded.v, exp=excluded.exp",
                (ns, key, json.dumps(value), time.time() + ttl if ttl else None))

    def hget(self, ns, key):
        row = self._q("SELECT v FROM kv WHERE ns=? AND k=? AND (exp IS NULL OR exp>=?)", (ns, key, time.time()))
        return json.loads(row[0][0]) if row else None

    def hdel(self, ns, key):
        return bool(self._q("DELETE FROM kv WHERE ns=? AND k=? RETURNING 1", (ns, key)))

    def hvals(self, ns):
        return [json.loads(v) for (v,) in
                self._q("SELECT v FROM kv WHERE ns=? AND (exp IS NULL OR exp>=?)", (ns, time.time()))]

    def expire_due(self, ns):
        return len(self._q("DELETE FROM kv WHERE ns=? AND exp<? RETURNING 1", (ns, time.time())))

    def claim(self, ns, key, ttl):
        now = time.time()
        return bool(self._q("INSERT INTO kv VALUES (?,?,'{}',?) ON CONFLICT(ns,k) DO UPDATE SET exp=excluded.exp "
                            "WHERE kv.exp<? RETURNING 1", (ns, key, now + ttl, now)))

    def sweep(self):
        return len(self._q("DELETE FROM kv WHERE exp<? RETURNING 1", (time.time(),)))

    def incr(self, ns, key, by=1):
        return self._q("INSERT INTO ctr VALUES (?,?,?) ON CONFLICT(ns,k) DO UPDATE SET n=n+excluded.n RETURNING n",
                       (ns, key, by))[0][0]

    def counters(self, ns):
        return dict(self._q("SELECT k, n FROM ctr WHERE ns=?", (ns,)))

    def backup(self, dest: str) -> None:
        """Consistent copy while the service is running (uses SQLite's online backup)."""
        os.close(os.open(dest, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
        out = sqlite3.connect(dest)
        try:
            with self._lock:
                self._db.backup(out)
        finally:
            out.close()


class RedisStore(StateStore):
    def __init__(self, url: str | None = None, prefix: str = "cs") -> None:
        import redis
        self.r = redis.from_url(url or os.getenv("REDIS_URL", "redis://localhost:6379/0"), decode_responses=True)
        self.p = prefix
        self.r.ping()

    def _hk(self, ns): return f"{self.p}:{ns}"
    def _ek(self, ns): return f"{self.p}:{ns}:exp"

    def claim(self, ns, key, ttl):
        return bool(self.r.set(f"{self.p}:claim:{ns}:{key}", "1", nx=True, ex=max(1, int(ttl))))

    def hset(self, ns, key, value, ttl=None):
        pipe = self.r.pipeline()
        pipe.hset(self._hk(ns), key, json.dumps(value))
        if ttl:
            pipe.zadd(self._ek(ns), {key: time.time() + ttl})
        else:
            pipe.zrem(self._ek(ns), key)
        pipe.execute()

    def hget(self, ns, key):
        exp = self.r.zscore(self._ek(ns), key)
        if exp and time.time() > exp:
            self.hdel(ns, key)
            return None
        v = self.r.hget(self._hk(ns), key)
        return json.loads(v) if v else None

    def hdel(self, ns, key):
        pipe = self.r.pipeline()
        pipe.hdel(self._hk(ns), key)
        pipe.zrem(self._ek(ns), key)
        n, _ = pipe.execute()
        return bool(n)

    def hvals(self, ns):
        self.expire_due(ns)
        return [json.loads(v) for v in self.r.hvals(self._hk(ns))]

    def hlen(self, ns):
        self.expire_due(ns)
        return self.r.hlen(self._hk(ns))

    def expire_due(self, ns):
        due = self.r.zrangebyscore(self._ek(ns), 0, time.time())
        if due:
            pipe = self.r.pipeline()
            pipe.hdel(self._hk(ns), *due)
            pipe.zrem(self._ek(ns), *due)
            pipe.execute()
        return len(due)

    def sweep(self):
        head, tail = f"{self.p}:", ":exp"
        return sum(self.expire_due(k[len(head):-len(tail)]) for k in self.r.scan_iter(f"{head}*{tail}"))

    def incr(self, ns, key, by=1):
        return self.r.hincrby(f"{self.p}:{ns}:ctr", key, by)

    def counters(self, ns):
        return {k: int(v) for k, v in self.r.hgetall(f"{self.p}:{ns}:ctr").items()}

    def publish(self, channel, message):
        self.r.publish(f"{self.p}:{channel}", json.dumps(message))

    def subscribe(self, channel):
        ps = self.r.pubsub()
        ps.subscribe(f"{self.p}:{channel}")
        for m in ps.listen():
            if m["type"] == "message":
                yield json.loads(m["data"])


def make_store(backend: str | None = None) -> StateStore:
    backend = backend or os.getenv("NGFW_STATE", "memory")
    if backend == "redis":
        return RedisStore()
    if backend == "sqlite":
        return SQLiteStore(os.getenv("NGFW_STATE_PATH", "artifacts/state/cognisecure.db"))
    if backend != "memory":
        raise ValueError(f"NGFW_STATE must be memory, sqlite or redis, not {backend!r}")
    return MemoryStore()
