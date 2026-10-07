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
import threading
import time
from typing import Any, Iterable


class StateStore:
    def hset(self, ns: str, key: str, value: dict, ttl: int | None = None) -> None: ...
    def hget(self, ns: str, key: str) -> dict | None: ...
    def hdel(self, ns: str, key: str) -> bool: ...
    def hvals(self, ns: str) -> list[dict]: ...
    def hlen(self, ns: str) -> int: ...
    def expire_due(self, ns: str) -> int: ...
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


class RedisStore(StateStore):
    def __init__(self, url: str | None = None, prefix: str = "cs") -> None:
        import redis
        self.r = redis.from_url(url or os.getenv("REDIS_URL", "redis://localhost:6379/0"), decode_responses=True)
        self.p = prefix
        self.r.ping()

    def _hk(self, ns): return f"{self.p}:{ns}"
    def _ek(self, ns): return f"{self.p}:{ns}:exp"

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
    return MemoryStore()
