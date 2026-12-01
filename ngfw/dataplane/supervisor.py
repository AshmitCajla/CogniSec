"""Run the API together with the configured traffic source (the container's main process).

``NGFW_DATAPLANE``:

* ``none``    - API only; flows arrive from external collectors (default)
* ``capture`` - watch ``CAP_IFACE`` passively with tcpdump, as one continuous stream
* ``nfqueue`` - inspect packets inline (Linux, with enforcement configured)

If any part stops, everything stops with an error, so the service manager restarts it and a dead
sensor is never mistaken for a quiet network. Kernel rules stay in place across a restart. In
``nfqueue`` mode packets bypass inspection while the process is down (fail-open for new
sources), but sources already blocked stay blocked in the kernel.
"""
from __future__ import annotations

import logging
import os
import signal
import subprocess
import sys
import time
import urllib.request

log = logging.getLogger("ngfw.supervisor")


def sensor_key() -> str:
    """A collector-only key for the built-in sensor. Replaced at each start and never written out."""
    given = os.getenv("NGFW_API_KEY")
    if given:
        return given
    from ..security.auth import Identity
    from ..state.store import MemoryStore, make_store
    store = make_store()
    if type(store) is MemoryStore:
        raise SystemExit("a built-in sensor needs NGFW_STATE=sqlite or redis, or NGFW_API_KEY")
    name = f"built-in sensor {os.uname().nodename}"[:64]
    ident = Identity(store)
    for k in ident.api_keys():
        if k["name"] == name:
            ident.revoke_api_key(k["id"])
    return ident.issue_api_key(name, "collector")


def wait_ready(port: str, api: subprocess.Popen, timeout: float = 180) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if api.poll() is not None:
            raise SystemExit("the API stopped while starting; see the messages above")
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=2):
                return
        except OSError:
            time.sleep(0.5)
    raise SystemExit("the API did not start in time")


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    from ..security.auth import validate_startup
    problems = validate_startup()
    plane = os.getenv("NGFW_DATAPLANE", "none")
    if plane not in ("none", "capture", "nfqueue"):
        problems.append(f"NGFW_DATAPLANE must be none, capture or nfqueue, not {plane!r}")
    if plane == "capture" and not os.getenv("CAP_IFACE"):
        problems.append("NGFW_DATAPLANE=capture needs CAP_IFACE, the interface to watch")
    if problems:
        for p in problems:
            log.error("startup refused: %s", p)
        return 78       # configuration error

    port = os.getenv("NGFW_PORT", "8000")
    procs: dict[str, subprocess.Popen] = {}
    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    code = 1
    try:
        procs["api"] = subprocess.Popen([
            sys.executable, "-m", "uvicorn", "ngfw.api.server:app", "--host", os.getenv("NGFW_BIND", "127.0.0.1"),
            "--port", port, "--no-server-header", "--timeout-graceful-shutdown", "15"])
        if plane != "none":
            wait_ready(port, procs["api"])
            url = f"http://127.0.0.1:{port}/api/v1/flows"
            env = {**os.environ, "NGFW_API_KEY": sensor_key(), "NGFW_INLINE_ML_POST": url}
            module = "ngfw.dataplane.nfqueue" if plane == "nfqueue" else "ngfw.capture.live"
            procs[plane] = subprocess.Popen([sys.executable, "-m", module], env=env)
        while not stopping:
            dead = next((n for n, p in procs.items() if p.poll() is not None), None)
            if dead:
                log.critical("%s stopped unexpectedly (exit code %s); stopping everything", dead,
                             procs[dead].returncode)
                break
            time.sleep(0.5)
        else:
            code = 0
    finally:
        for proc in reversed(list(procs.values())):     # the sensor first, then the API
            if proc.poll() is None:
                proc.terminate()
        deadline = time.time() + 20
        for proc in procs.values():
            try:
                proc.wait(max(0.1, deadline - time.time()))
            except subprocess.TimeoutExpired:
                proc.kill()
    return code


if __name__ == "__main__":
    raise SystemExit(main())
