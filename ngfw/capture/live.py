"""Live passive capture: tcpdump, flow tracking, then the API.

tcpdump streams packets continuously. Cutting a capture into files would split conversations and
could make a server look like the source of a connection.

Environment: ``CAP_IFACE`` (required), ``CAP_FILTER`` (a tcpdump filter), ``NGFW_FLOW_IDLE``
(seconds before an unfinished flow is scored), ``NGFW_API_KEY`` and ``NGFW_INLINE_ML_POST``.
``NGFW_ENCRYPTED_META=1`` attaches TLS/QUIC handshake metadata to each flow (off by default). It needs
1,600 captured bytes per packet instead of 256, because a ClientHello is usually 500 to 2,000 bytes.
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
from ..dataplane.packet import CaptureError, decode_frame, icmp_requester, read_capture
from ..dataplane.sender import Sender

log = logging.getLogger("ngfw.capture")


ENCRYPTED_META = os.getenv("NGFW_ENCRYPTED_META", "0") == "1"


def command(iface: str, bpf: str) -> list[str]:
    if not re.fullmatch(r"[A-Za-z0-9_.:@-]{1,32}", iface) or iface.startswith("-"):
        raise SystemExit("CAP_IFACE is not a valid interface name")
    # Headers and the TLS ClientHello are enough; whole payloads are never captured. "--" stops
    # the filter from being read as options, some of which could run programs.
    snap = "1600" if ENCRYPTED_META else "256"
    return ["tcpdump", "-i", iface, "-n", "-s", snap, "-U", "-Z", "root", "-w", "-", "--", *bpf.split()]


def run() -> int:
    url = os.environ["NGFW_INLINE_ML_POST"]
    seen: Counter = Counter()
    icmp: Counter = Counter()
    post = Sender(url, "capture", stats=lambda: seen.copy())
    tracker = FlowTracker(idle_timeout_s=float(os.getenv("NGFW_FLOW_IDLE", "15")), encrypted_meta=ENCRYPTED_META)
    lock = threading.Lock()
    proc = subprocess.Popen(command(os.environ["CAP_IFACE"], os.getenv("CAP_FILTER", "")), stdout=subprocess.PIPE)
    stopping = threading.Event()

    def stop(*_):
        stopping.set()
        proc.terminate()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    def flush() -> None:
        last = time.time()
        while not stopping.wait(2):
            with lock:
                now = time.time()
                done = tracker.prune_idle(now)
                look = now - last >= 5
                obs = tracker.observations(now, icmp, now - last) if look else []
                if look:
                    icmp.clear()
                    last = now
            for f in done:
                post(f)
            post.observe(obs)

    threading.Thread(target=flush, daemon=True).start()
    packets = parsed = errors = 0
    try:
        for ts, link, frame in read_capture(proc.stdout):
            try:
                p, why, ip = decode_frame(frame, link, ts)
                packets += 1
                seen["packets"] += 1
                if p is None:
                    seen[f"uninspected_{why}"] += 1
                    if why == "icmp" and (sender_ip := icmp_requester(ip)):
                        with lock:
                            icmp[sender_ip] += 1
                    # Warn, but never stop: anyone could send 1,000 pings or ARP packets to a quiet
                    # network. A capture format that we cannot read raises CaptureError instead.
                    if packets == 1000 and parsed == 0:
                        log.warning("the first %d packets had no TCP or UDP: %s. Check that this is the right "
                                    "interface", packets, dict(seen))
                    continue
                parsed += 1
                with lock:
                    _, done = tracker.observe(p, ip if ENCRYPTED_META else None)
                if done:
                    post(done)
            except CaptureError:        # every packet would fail in the same way: stop and say so
                raise
            except Exception as e:      # one bad packet must not stop monitoring
                errors += 1
                seen["uninspected_error"] += 1
                if errors <= 5 or errors % 1000 == 0:
                    log.warning("packet skipped (%d so far): %s", errors, e)
    except CaptureError as e:
        log.critical("the capture cannot be read; stopping: %s", e)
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
