"""Deliver sensor data to the API without ever making the packet path wait.

``submit`` and ``event`` only append to bounded queues. One background thread does all network
work, keeps data through an API outage, and counts anything it has to drop, so a detection gap
is visible instead of silent.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
import urllib.error
import urllib.request
from collections import Counter, deque

log = logging.getLogger("ngfw.sender")


class Sender:
    def __init__(self, url: str, kind: str, batch: int = 100, max_queue: int = 20_000, interval: float = 1.0,
                 report_every: float = 5.0, stats=None, timeout: float = 5.0):
        self.url, self.kind, self.batch, self.interval = url, kind, batch, interval
        self.report_url = url.rsplit("/", 1)[0] + "/sensor/report"
        self.name = f"{os.uname().nodename}-{kind}"[:64]
        self.max_queue, self.report_every, self.timeout = max_queue, report_every, timeout
        self.stats = stats or (lambda: {})
        self.flows: deque = deque()
        self.events: deque = deque()
        self.counts: Counter = Counter()
        self.observed: list[dict] = []      # only the latest: an old observation is no longer true
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self._run, name="sensor-sender", daemon=True)
        self.thread.start()

    # -- called from the packet path: never blocks on the network
    def _put(self, q: deque, item: dict, lost: str) -> None:
        with self.lock:
            if len(q) >= self.max_queue:
                q.popleft()
                self.counts[lost] += 1
            q.append(item)
        if len(q) >= self.batch:
            self.wake.set()

    def submit(self, flow: dict) -> None:
        self._put(self.flows, flow, "flows_lost")

    __call__ = submit

    def event(self, ev: dict) -> None:
        self._put(self.events, ev, "events_lost")

    def observe(self, observations: list[dict]) -> None:
        if observations:
            with self.lock:
                self.observed = observations[:200]
            self.wake.set()

    # -- background thread
    def _post(self, url: str, body) -> str:
        """Returns sent, retry (worth trying again) or refused (it never will be accepted)."""
        req = urllib.request.Request(url, json.dumps(body).encode(), {
            "Content-Type": "application/json", "X-API-Key": os.getenv("NGFW_API_KEY", "")})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                r.read()
            return "sent"
        except urllib.error.HTTPError as e:
            # 401/403 can be fixed while we wait (for example a replaced key); 4xx data errors cannot
            return "refused" if e.code in (400, 413, 422) else "retry"
        except (OSError, ValueError) as e:
            log.debug("post failed: %s", e)
            return "retry"

    def _send_flows(self) -> bool:
        while True:
            with self.lock:
                chunk = [self.flows.popleft() for _ in range(min(self.batch, len(self.flows)))]
            if not chunk:
                return True
            result = self._post(self.url, chunk)
            if result == "sent":
                self.counts["flows_sent"] += len(chunk)
            elif result == "refused" and len(chunk) > 1:
                for f in chunk:         # one bad record must not lose the other 99
                    self._one(f)
            elif result == "refused":
                self.counts["flows_refused"] += 1
            else:
                self._put_back(self.flows, chunk, "flows_lost")
                return False

    def _one(self, flow: dict) -> None:
        result = self._post(self.url, [flow])
        if result == "retry":
            self._put_back(self.flows, [flow], "flows_lost")
        else:
            self.counts["flows_sent" if result == "sent" else "flows_refused"] += 1

    def _put_back(self, q: deque, items: list, lost: str) -> None:
        with self.lock:
            room = max(0, self.max_queue - len(q))
            self.counts[lost] += len(items) - min(room, len(items))
            q.extendleft(reversed(items[len(items) - room:] if room < len(items) else items))

    def _report(self) -> bool:
        with self.lock:
            evs = [self.events.popleft() for _ in range(min(500, len(self.events)))]
            seen, self.observed = self.observed, []
            body = {"sensor": self.name, "kind": self.kind, "events": evs, "observations": seen,
                    "stats": {**{k: int(v) for k, v in self.stats().items()},
                              **{k: int(self.counts[k]) for k in
                                 ("flows_sent", "flows_lost", "flows_refused", "events_lost")},
                              "flows_queued": len(self.flows)}}
        result = self._post(self.report_url, body)
        if result == "retry":
            self._put_back(self.events, evs, "events_lost")
        elif result == "refused":
            self.counts["events_lost"] += len(evs)
            log.error("the API refused a sensor report with %d event(s)", len(evs))
        return result == "sent"

    def _run(self) -> None:
        backoff, reported, down = 0.0, 0.0, False
        while not self.stopping.is_set():
            self.wake.wait(max(self.interval, backoff))
            self.wake.clear()
            if backoff and self.stopping.wait(backoff):     # a full queue must not cause a busy loop
                break
            try:
                ok = self._send_flows()
                if ok and (self.events or self.observed or time.monotonic() - reported >= self.report_every):
                    ok = self._report()
                    reported = time.monotonic()
            except Exception:
                log.exception("sensor sender error")
                ok = False
            if ok:
                if down:
                    log.warning("the API is reachable again; %d flow(s) were lost", self.counts["flows_lost"])
                backoff, down = 0.0, False
            else:
                if not down:
                    log.error("the API is unreachable; keeping up to %d flows in memory", self.max_queue)
                backoff, down = min(10.0, max(1.0, backoff * 2)), True

    def close(self) -> None:
        """Stop, trying once more to deliver what is queued."""
        self.stopping.set()
        self.wake.set()
        self.thread.join(timeout=self.timeout + 2)
        if not self.thread.is_alive() and self._send_flows():
            self._report()
