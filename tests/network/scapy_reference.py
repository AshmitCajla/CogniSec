"""The Scapy classifier that 2.0.0-rc1 used, kept only as an independent reference for tests.

Scapy (GPL-2.0-only) is a test tool. The product does not import, include or install it.
"""
import time

from ngfw.dataplane.packet import dns_name


def reference(ip) -> tuple["object | None", str | None]:
    """scapy IP packet -> (Packet, None), or (None, why it cannot be inspected)."""
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment

    from ngfw.dataplane.flowtracker import Packet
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
