"""Flow message bus (the seam where Kafka goes in production).

Collectors publish raw flows to a stream; a consumer group of stateless inference workers
reads them, so throughput scales by adding workers. Partitioning by source IP keeps every
flow from one source on one worker, which the graph model and the per-source alert counter
need to stay consistent.

Backends:
* ``MemoryBus``   - an in-process queue, for single-node runs and tests.
* ``RedisStreamBus`` - Redis Streams with consumer groups and acks. Swap for Kafka in a large
  deployment by keeping this same publish/consume interface (partition key -> Kafka key,
  consumer group -> Kafka group); nothing else in the pipeline changes.
"""
from __future__ import annotations

import json
import logging
import os
import queue
import socket
import time
from typing import Callable, Iterator


log = logging.getLogger("ngfw.bus")


def partition(key: str, n: int) -> int:
    """Stable partition for a source IP (FNV-1a), so a source always maps to one worker."""
    h = 2166136261
    for b in key.encode():
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return h % max(1, n)


class MemoryBus:
    def __init__(self) -> None:
        self.q: "queue.Queue[dict]" = queue.Queue(maxsize=100000)

    def publish(self, flow: dict) -> None:
        self.q.put(flow)

    def consume(self, handler: Callable[[list[dict]], None], batch: int = 64, idle_ms: int = 50) -> None:
        buf: list[dict] = []
        while True:
            try:
                buf.append(self.q.get(timeout=idle_ms / 1000))
                while len(buf) < batch:
                    buf.append(self.q.get_nowait())
            except queue.Empty:
                pass
            if buf:
                handler(buf)
                buf = []


class RedisStreamBus:
    def __init__(self, url: str | None = None, stream: str = "cs:flows", group: str = "inference") -> None:
        import redis
        self.r = redis.from_url(url or os.getenv("REDIS_URL", "redis://localhost:6379/0"), decode_responses=True)
        self.stream, self.group = stream, group
        self.consumer = f"{socket.gethostname()}-{os.getpid()}"
        try:
            self.r.xgroup_create(self.stream, self.group, id="0", mkstream=True)
        except Exception:
            pass  # group already exists

    def publish(self, flow: dict) -> None:
        self.r.xadd(self.stream, {"d": json.dumps(flow)}, maxlen=1_000_000, approximate=True)

    def consume(self, handler: Callable[[list[dict]], None], batch: int = 64, block_ms: int = 200) -> None:
        while True:
            resp = self.r.xreadgroup(self.group, self.consumer, {self.stream: ">"}, count=batch, block=block_ms)
            if not resp:
                continue
            ids, flows = [], []
            for _, entries in resp:
                for mid, fields in entries:
                    ids.append(mid)
                    flows.append(json.loads(fields["d"]))
            if flows:
                try:
                    handler(flows)
                except Exception as e:
                    # Keep the batch for investigation instead of silently losing it.
                    log.exception("batch of %d flows failed; moved to %s:failed", len(flows), self.stream)
                    for f in flows:
                        self.r.xadd(f"{self.stream}:failed", {"d": json.dumps(f), "error": str(e)[:300]},
                                    maxlen=10_000, approximate=True)
                self.r.xack(self.stream, self.group, *ids)

    def pending(self) -> int:
        try:
            return int(self.r.xlen(self.stream))
        except Exception:
            return 0


def make_bus(backend: str | None = None):
    backend = backend or os.getenv("NGFW_BUS", "memory")
    return RedisStreamBus() if backend == "redis" else MemoryBus()
