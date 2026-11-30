"""Live passive capture: tcpdump, flow tracking, then the API.

tcpdump streams packets continuously. Cutting a capture into files would split conversations and
could make a server look like the source of a connection.

Environment: ``CAP_IFACE`` (required), ``CAP_FILTER`` (a tcpdump filter), ``NGFW_FLOW_IDLE``
(seconds before an unfinished flow is scored), ``NGFW_API_KEY`` and ``NGFW_INLINE_ML_POST``.
"""
from __future__ import annotations

import logging
import os
import re
import signal
import subprocess
import threading
import time
from collections import Counter

from ..dataplane.flowtracker import FlowTracker
from ..dataplane.nfqueue import classify
from ..dataplane.sender import Sender

log = logging.getLogger("ngfw.capture")


def command(iface: str, bpf: str) -> list[str]:
    if not re.fullmatch(r"[A-Za-z0-9_.:@-]{1,32}", iface) or iface.startswith("-"):
        raise SystemExit("CAP_IFACE is not a valid interface name")
    # Headers and the TLS ClientHello are enough; whole payloads are never captured. "--" stops
    # the filter from being read as options, some of which could run programs.
    return ["tcpdump", "-i", iface, "-n", "-s", "256", "-U", "-Z", "root", "-w", "-", "--", *bpf.split()]


def run() -> int:
    # Loading these registers the link types. Without them every packet is unreadable raw data.
    import scapy.layers.inet6  # noqa: F401
    import scapy.layers.l2  # noqa: F401
    from scapy.utils import PcapReader
    url = os.environ["NGFW_INLINE_ML_POST"]
    seen: Counter = Counter()
    post = Sender(url, "capture", stats=lambda: seen.copy())
    tracker = FlowTracker(idle_timeout_s=float(os.getenv("NGFW_FLOW_IDLE", "15")))
    lock = threading.Lock()
    proc = subprocess.Popen(command(os.environ["CAP_IFACE"], os.getenv("CAP_FILTER", "")), stdout=subprocess.PIPE)
    stopping = threading.Event()

    def stop(*_):
        stopping.set()
        proc.terminate()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    def flush() -> None:
        while not stopping.wait(2):
            with lock:
                done = tracker.prune_idle(time.time())
            for f in done:
                post(f)

    threading.Thread(target=flush, daemon=True).start()
    packets = parsed = errors = 0
    try:
        for raw in PcapReader(proc.stdout):
            try:
                p, why = classify(raw)
                packets += 1
                seen["packets"] += 1
                if p is None:
                    seen[f"uninspected_{why}"] += 1
                    if packets >= 1000 and parsed == 0:     # never sit blind while looking healthy
                        log.critical("none of %d packets could be read; stopping", packets)
                        break
                    continue
                parsed += 1
                with lock:
                    _, done = tracker.observe(p)
                if done:
                    post(done)
            except Exception as e:      # one bad packet must not stop monitoring
                errors += 1
                seen["uninspected_error"] += 1
                if errors <= 5 or errors % 1000 == 0:
                    log.warning("packet skipped (%d so far): %s", errors, e)
    except EOFError:
        pass
    finally:
        if proc.poll() is None:
            proc.terminate()
        code = proc.wait(timeout=10)
        post.close()
    log.info("capture ended: %d packets, %d skipped", packets, errors)
    if stopping.is_set():
        return 0
    log.error("tcpdump stopped unexpectedly (exit code %s)", code)
    return 1


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    raise SystemExit(run())
