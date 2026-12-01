"""Inline NFQUEUE data plane (Linux) — the per-packet enforcement path.

Enable with ``NGFW_DATAPLANE=nfqueue``. Instead of batching a pcap every few seconds, the kernel
hands each not-yet-classified packet to this process for an immediate verdict, and every rule the
firewall installs is then enforced by the kernel at line rate. This is what makes CogniSecure an
*inline* firewall rather than a detect-and-block-a-few-seconds-later sensor.

nftables layout (two chains on the same hook, run in priority order):

    forward/input  priority -10   (chain "cognisecure")  -> the enforced DROP/RATE_LIMIT rules
    forward/input  priority  0     (chain "cs_inspect")   -> ``queue num N bypass`` to userspace

So a source that is already blocked is dropped at -10 and never reaches userspace (line rate);
only unclassified packets are queued here. ``bypass`` fails open if this process dies, so a
crash degrades to a plain forwarding box rather than a black hole.

Requires Linux, root, ``nftables``, and the ``netfilterqueue`` Python package (installed in the
container image). The packet-path logic lives in :mod:`ngfw.dataplane.inline`
and is unit-tested there; this module is the OS glue.

  sudo NGFW_FW_MODE=forward python -m ngfw.dataplane.nfqueue --queue 0
"""
from __future__ import annotations

import argparse
import logging
import os
import threading
import time
from collections import Counter

from .packet import decode, icmp_requester

log = logging.getLogger("ngfw.dataplane")

TABLE = "inet cognisecure"


QUEUE_LENGTH = 8192


def build_queue_rules(mode: str = "forward", queue_num: int = 0, max_pps: int = 8000) -> list[str]:
    """nft commands that funnel unclassified packets to the userspace queue. Pure/testable.

    ``bypass`` covers only a *missing* program. If the program is too slow and the queue fills, the
    kernel **drops** packets. So at most ``max_pps`` packets a second go to inspection, in bursts
    smaller than the queue. The rest are counted and pass uninspected. Blocks still apply to all
    of them, because those are in an earlier chain.
    """
    if not 100 <= max_pps <= 1_000_000:
        raise ValueError("it must be from 100 to 1000000")
    burst = min(max_pps // 4, QUEUE_LENGTH // 4)
    hook = "input" if mode == "host" else "forward"
    chain = "cs_inspect"
    return [
        f"add table {TABLE}",
        f"add chain {TABLE} {chain} {{ type filter hook {hook} priority 0 ; policy accept ; }}",
        f"flush chain {TABLE} {chain}",
        f"add rule {TABLE} {chain} limit rate {max_pps}/second burst {burst} packets queue num {queue_num} bypass",
        f"add rule {TABLE} {chain} counter comment cs-overload",
    ]


def overload_count() -> int:
    """Packets that skipped inspection because there were too many. 0 if it cannot be read."""
    import json
    import subprocess
    try:
        out = subprocess.run(["nft", "-j", "list", "chain", *TABLE.split(), "cs_inspect"], capture_output=True,
                             text=True, timeout=5, check=True).stdout
        return sum(int(e["counter"]["packets"]) for item in json.loads(out)["nftables"]
                   if item.get("rule", {}).get("comment") == "cs-overload"
                   for e in item["rule"]["expr"] if isinstance(e.get("counter"), dict))
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        return 0


def _setup_nft(cmds: list[str]) -> None:
    import subprocess
    for c in cmds:
        try:
            subprocess.run(["nft", *c.split()], check=True, capture_output=True, timeout=5)
        except Exception as e:  # pragma: no cover - needs root/nft
            raise SystemExit(f"could not install the inspection queue, so nothing would be inspected: {c} ({e})")


def run(queue_num: int = 0, mode: str | None = None) -> None:  # pragma: no cover - needs root/netfilter
    from netfilterqueue import NetfilterQueue

    from ..firewall.enforcer import Enforcer
    from ..soar.safety import Guardrails, SafetyController
    from ..state.store import RedisStore, SQLiteStore, make_store
    from ..firewall.protections import ProtectionConfig, ProtectionEngine
    from .flowtracker import FlowTracker
    from .inline import VERDICT_ACCEPT, InlineEngine
    from .sender import Sender
    from ..firewall.hosts import HostRegistry

    mode = mode or os.getenv("NGFW_FW_MODE", "forward")
    if os.getenv("NGFW_EXECUTE") != "1" or not os.getenv("NGFW_MGMT_CIDRS"):
        raise SystemExit("Refusing to start the inline data plane: set NGFW_EXECUTE=1 to confirm enforcement, "
                         "and NGFW_MGMT_CIDRS to your management network so you cannot be locked out.")
    if mode == "forward":       # routing is the operator's decision; never change it from here
        with open("/proc/sys/net/ipv4/ip_forward") as f:
            if f.read().strip() != "1":
                log.warning("IPv4 forwarding is off, so this machine is not routing traffic yet")

    # The same rules, mode and guardrails as the API process, which must share this store.
    store = make_store()
    if not isinstance(store, (SQLiteStore, RedisStore)):
        raise SystemExit("NGFW_STATE must be sqlite or redis so this process and the API share one rule table")
    safety = SafetyController(os.getenv("NGFW_MODE", "assisted"), Guardrails.from_env(), store)

    def sync_mode() -> None:
        saved = (store.hget("settings", "safety") or {}).get("mode")
        if saved in safety.MODES:
            safety.mode = saved

    sync_mode()
    # A short cache, so an unblock made in the API process reaches this one quickly
    fw = Enforcer(backend="nftables", execute=True, mode=mode, store=store, cache_ttl=0.25)
    try:
        rules = build_queue_rules(mode, queue_num, int(os.getenv("NGFW_INLINE_MAX_PPS", "8000")))
    except ValueError as e:
        raise SystemExit(f"NGFW_INLINE_MAX_PPS is not valid: {e}") from None
    _setup_nft(rules)                    # creates the priority-0 queue chain
    ml_url = os.getenv("NGFW_INLINE_ML_POST")
    hosts = HostRegistry(store=store)
    trusted: set[str] = set(hosts.refresh_trusted())
    uninspected: Counter = Counter()
    sender = Sender(ml_url, "inline", stats=lambda: {
        **{k: engine.stats[k] for k in ("packets", "dropped", "suppressed", "events_skipped")},
        **{f"uninspected_{k}": v for k, v in uninspected.copy().items()}}) if ml_url else None
    if sender is None:
        log.warning("NGFW_INLINE_ML_POST is not set: flows are not scored, and inline decisions are not audited")
    engine = InlineEngine(enforcer=fw, protection=ProtectionEngine(ProtectionConfig.from_env()), on_flow=sender,
                          safety=safety, trusted=lambda ip: ip in trusted,
                          on_event=sender.event if sender else None,
                          tracker=FlowTracker(idle_timeout_s=float(os.getenv("NGFW_FLOW_IDLE", "15")), signals=True))
    safety.trusted = lambda ip: ip in trusted

    lock = threading.Lock()         # packets and housekeeping share the flow table
    skipped = [overload_count()]

    def _hk() -> None:
        while True:
            time.sleep(1.0)
            try:
                count = overload_count()
                if count > skipped[0]:
                    uninspected["overload"] += count - skipped[0]
                    with lock:
                        engine.overloaded(time.time())
                skipped[0] = count
                sync_mode()
                current = hosts.refresh_trusted()       # the store is read here, never per packet
                trusted.intersection_update(current)
                trusted.update(current)
                with lock:
                    engine.housekeeping(time.time())
                    seen = engine.observations(time.time())
                if sender is not None:
                    sender.observe(seen)
            except Exception as e:
                log.warning("housekeeping error: %s", e)

    threading.Thread(target=_hk, daemon=True).start()

    def cb(pkt) -> None:
        try:
            raw = pkt.get_payload()
            m, why, _ = decode(raw, time.time())
            if m is None:           # not inspected: address rules still apply in the kernel
                uninspected[why] += 1
                if why == "icmp" and (sender_ip := icmp_requester(raw)):
                    with lock:
                        engine.icmp[sender_ip] += 1
                pkt.accept()
                return
            with lock:
                verdict = engine.on_packet(m)
            pkt.accept() if verdict == VERDICT_ACCEPT else pkt.drop()
        except Exception as e:  # fail open on parse/logic error — never black-hole the network
            uninspected["error"] += 1
            if uninspected["error"] <= 5 or uninspected["error"] % 1000 == 0:
                log.warning("packet could not be inspected (%d so far): %s", uninspected["error"], e)
            pkt.accept()

    def stop(*_):
        raise KeyboardInterrupt

    import signal
    signal.signal(signal.SIGTERM, stop)
    nfq = NetfilterQueue()
    nfq.bind(queue_num, cb, QUEUE_LENGTH)
    log.info("inline data plane bound to NFQUEUE %d (mode=%s)", queue_num, mode)
    try:
        nfq.run()
    except KeyboardInterrupt:
        pass
    finally:
        nfq.unbind()
        if sender is not None:
            sender.close()


def main() -> None:
    ap = argparse.ArgumentParser(description="CogniSecure inline NFQUEUE data plane (Linux)")
    ap.add_argument("--queue", type=int, default=int(os.getenv("NGFW_NFQUEUE", "0")))
    ap.add_argument("--mode", default=os.getenv("NGFW_FW_MODE", "forward"), choices=["forward", "host"])
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO)
    run(a.queue, a.mode)


if __name__ == "__main__":
    main()
