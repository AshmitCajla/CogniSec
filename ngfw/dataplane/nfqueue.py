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

Requires Linux, root, ``nftables``, and the ``netfilterqueue`` + ``scapy`` Python packages
(installed in the container image). The packet-path logic lives in :mod:`ngfw.dataplane.inline`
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

log = logging.getLogger("ngfw.dataplane")

TABLE = "inet cognisecure"


def build_queue_rules(mode: str = "forward", queue_num: int = 0) -> list[str]:
    """nft commands that funnel unclassified packets to the userspace queue. Pure/testable."""
    hook = "input" if mode == "host" else "forward"
    chain = "cs_inspect"
    return [
        f"add table {TABLE}",
        f"add chain {TABLE} {chain} {{ type filter hook {hook} priority 0 ; policy accept ; }}",
        f"flush chain {TABLE} {chain}",
        f"add rule {TABLE} {chain} queue num {queue_num} bypass",
    ]


def _setup_nft(cmds: list[str]) -> None:
    import subprocess
    for c in cmds:
        try:
            subprocess.run(["nft", *c.split()], check=True, capture_output=True, timeout=5)
        except Exception as e:  # pragma: no cover - needs root/nft
            raise SystemExit(f"could not install the inspection queue, so nothing would be inspected: {c} ({e})")


def dns_name(payload: bytes) -> str | None:
    """The first name in a DNS query, or None. Strict and bounded: the input is untrusted."""
    if len(payload) < 17 or payload[2] & 0x80 or int.from_bytes(payload[4:6], "big") != 1:
        return None
    labels, i, total = [], 12, 0
    while i < len(payload):
        n = payload[i]
        if n == 0:
            return ".".join(labels) if labels else None
        total += n + 1
        if n > 63 or total > 255 or i + 1 + n > len(payload):       # includes compression pointers
            return None
        labels.append("".join(chr(c) if 33 <= c < 127 and c != 46 else "?" for c in payload[i + 1:i + 1 + n]))
        i += 1 + n
    return None


def classify(ip) -> tuple["object | None", str | None]:
    """scapy IP packet -> (Packet, None), or (None, why it cannot be inspected)."""
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment

    from .flowtracker import Packet
    if IP in ip:
        i = ip[IP]
        size, v6 = int(i.len or len(i)), False
        if int(i.frag) > 0:                     # no port numbers after the first fragment
            return None, "fragment"
    elif IPv6 in ip:
        i = ip[IPv6]
        size, v6 = 40 + int(i.plen or len(i) - 40), True
        if IPv6ExtHdrFragment in ip and int(ip[IPv6ExtHdrFragment].offset) > 0:
            return None, "fragment"
    else:
        return None, "not_ip"
    ts = float(getattr(ip, "time", 0) or time.time())
    # A packet quoted inside an ICMP error is not traffic, so the transport header must be the
    # outer one. ``size`` comes from the IP header: no link-layer header, and safe with short captures.
    l4 = i.payload
    while v6 and type(l4).__name__.startswith("IPv6ExtHdr"):
        l4 = l4.payload
    if not v6:
        header = int(i.ihl or 5) * 4
    else:                       # len() rebuilds the packet, so only do it when there are extensions
        header = 40 if l4 is i.payload else len(i) - len(l4)
    if isinstance(l4, TCP):
        fl = int(l4.flags)
        data = max(0, size - header - int(l4.dataofs or 5) * 4)
        return Packet(ts, i.src, i.dst, int(l4.sport), int(l4.dport), "tcp", size,
                      syn=bool(fl & 0x02), ack=bool(fl & 0x10), rst=bool(fl & 0x04),
                      fin=bool(fl & 0x01), psh=bool(fl & 0x08), window=int(l4.window), payload=data), None
    if isinstance(l4, UDP):
        query = dns_name(bytes(l4.payload)) if l4.dport == 53 else None
        return Packet(ts, i.src, i.dst, int(l4.sport), int(l4.dport), "udp", size,
                      payload=max(0, size - header - 8), dns_query=query), None
    if isinstance(l4, ICMP) or (v6 and int(getattr(i, "nh", 0)) == 58) or type(l4).__name__.startswith("ICMPv6"):
        return None, "icmp"
    return None, "other_protocol"


def _parse(ip, ts: float | None = None) -> "object | None":
    """scapy IP packet -> dataplane.Packet (TCP/UDP only)."""
    p = classify(ip)[0]
    if p is not None:
        p.ts = time.time() if ts is None else ts
    return p


def run(queue_num: int = 0, mode: str | None = None) -> None:  # pragma: no cover - needs root/netfilter
    from netfilterqueue import NetfilterQueue
    from scapy.layers.inet import IP
    from scapy.layers.inet6 import IPv6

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
    _setup_nft(build_queue_rules(mode, queue_num))                    # creates the priority-0 queue chain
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

    def _hk() -> None:
        while True:
            time.sleep(2.0)
            try:
                sync_mode()
                current = hosts.refresh_trusted()       # the store is read here, never per packet
                trusted.intersection_update(current)
                trusted.update(current)
                with lock:
                    engine.housekeeping(time.time())
            except Exception as e:
                log.warning("housekeeping error: %s", e)

    threading.Thread(target=_hk, daemon=True).start()

    def cb(pkt) -> None:
        try:
            raw = pkt.get_payload()
            m, why = classify(IPv6(raw) if raw[0] >> 4 == 6 else IP(raw))
            if m is None:           # not inspected: address rules still apply in the kernel
                uninspected[why] += 1
                pkt.accept()
                return
            m.ts = time.time()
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
    nfq.bind(queue_num, cb)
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
