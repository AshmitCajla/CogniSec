"""Read packets and capture files with the standard library only.

Every input is untrusted. All reads are checked against the data that is really there, loops are
limited, and bad packets are named ``malformed``. Nothing here keeps state or allocates memory
because of a length that a packet claims.

* :func:`decode` - raw IP bytes (as NFQUEUE gives them) to a :class:`Packet`
* :func:`decode_frame` - the same, with a link-layer header in front (as captures have)
* :func:`read_capture` - a pcap or pcapng file, or a live stream from tcpdump

Sizes come from the IP header, so they are right even if the capture kept only the first bytes.
"""
from __future__ import annotations

import functools
import socket
import struct
from typing import BinaryIO, Iterator

from .flowtracker import Packet

# why a packet cannot be inspected
REASONS = ("not_ip", "fragment", "icmp", "other_protocol", "malformed")
_TCP, _UDP, _ICMP, _ICMP6 = 6, 17, 1, 58
_HOP, _ROUTING, _FRAGMENT, _DEST, _AUTH = 0, 43, 44, 60, 51
MAX_RECORD = 262_144        # larger than any real packet: the file is damaged or hostile
MAX_BLOCK = 16 * 1024 * 1024


class CaptureError(ValueError):
    """The capture file is damaged, or is not a format that we read."""


@functools.lru_cache(maxsize=65_536)
def _v4(raw: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET, raw)


@functools.lru_cache(maxsize=65_536)
def _v6(raw: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET6, raw)


def dns_name(payload: bytes) -> str | None:
    """The first name in a DNS query, or None."""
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


def decode(b: bytes, ts: float = 0.0) -> tuple[Packet | None, str | None, int]:
    """(packet, None, where its data starts), or (None, reason, 0). ``b`` starts at the IP header."""
    n = len(b)
    if n < 20:
        return None, "not_ip" if not b or b[0] >> 4 not in (4, 6) else "malformed", 0
    version = b[0] >> 4
    if version == 4:
        header = (b[0] & 15) * 4
        size = (b[2] << 8) | b[3] or n          # 0 when the network card fills it in later
        if header < 20 or size < header:
            return None, "malformed", 0
        if ((b[6] << 8) | b[7]) & 0x1FFF:       # only the first fragment has port numbers
            return None, "fragment", 0
        proto, src, dst, at = b[9], b[12:16], b[16:20], header
    elif version == 6:
        if n < 40:
            return None, "malformed", 0
        size = 40 + ((b[4] << 8) | b[5] or n - 40)
        proto, src, dst, at = b[6], b[8:24], b[24:40], 40
        for _ in range(8):                      # a real packet has few extension headers
            if proto in (_HOP, _ROUTING, _DEST):
                if at + 2 > n:
                    return None, "malformed", 0
                proto, at = b[at], at + (b[at + 1] + 1) * 8
            elif proto == _AUTH:
                if at + 2 > n:
                    return None, "malformed", 0
                proto, at = b[at], at + (b[at + 1] + 2) * 4
            elif proto == _FRAGMENT:
                if at + 8 > n:
                    return None, "malformed", 0
                if ((b[at + 2] << 8) | b[at + 3]) & 0xFFF8:
                    return None, "fragment", 0
                proto, at = b[at], at + 8
            else:
                break
        else:
            return None, "malformed", 0
        if at > size:
            return None, "malformed", 0
    else:
        return None, "not_ip", 0

    text = _v4 if version == 4 else _v6
    if proto == _TCP:
        if at + 20 > n or at + 20 > size:
            return None, "malformed", 0
        length = (b[at + 12] >> 4) * 4
        if length < 20 or at + length > size:
            return None, "malformed", 0
        f = b[at + 13]
        return Packet(ts, text(src), text(dst), (b[at] << 8) | b[at + 1], (b[at + 2] << 8) | b[at + 3], "tcp", size,
                      syn=bool(f & 2), ack=bool(f & 16), rst=bool(f & 4), fin=bool(f & 1), psh=bool(f & 8),
                      window=(b[at + 14] << 8) | b[at + 15], payload=size - at - length), None, at + length
    if proto == _UDP:
        if at + 8 > n or at + 8 > size:
            return None, "malformed", 0
        dport = (b[at + 2] << 8) | b[at + 3]
        return Packet(ts, text(src), text(dst), (b[at] << 8) | b[at + 1], dport, "udp", size, payload=size - at - 8,
                      dns_query=dns_name(b[at + 8:size]) if dport == 53 else None), None, at + 8
    if proto == (_ICMP if version == 4 else _ICMP6):
        return None, "icmp", at
    return None, "other_protocol", 0


_ICMP_REQUESTS = {4: (8, 13, 15, 17), 6: (128,)}        # echo, and IPv4's old timestamp/information/mask


def icmp_requester(b: bytes) -> str | None:
    """Who sent this ICMP *request*. None for anything else.

    Replies and errors are never counted: the victim of a flood sends them, so counting them would
    let an attacker get the victim rate-limited. IPv6 neighbour discovery is not counted either.
    """
    _, why, at = decode(b)
    if why != "icmp" or not 20 <= at < len(b) or b[at] not in _ICMP_REQUESTS[b[0] >> 4]:
        return None
    return source(b)


def source(b: bytes) -> str | None:
    """The sender's address, for packets such as ICMP that are counted but not tracked."""
    if len(b) >= 20 and b[0] >> 4 == 4:
        return _v4(b[12:16])
    return _v6(b[8:24]) if len(b) >= 40 and b[0] >> 4 == 6 else None


# ------------------------------------------------------------------ link layers
_IP_TYPES = (0x0800, 0x86DD)


def ip_offset(b: bytes, link: int) -> int | None:
    """Where the IP header starts in a captured frame, or None if it is not IP."""
    if link == 1:                               # Ethernet, with up to two VLAN tags
        at = 12
        for _ in range(3):
            if at + 2 > len(b):
                return None
            kind = (b[at] << 8) | b[at + 1]
            if kind in _IP_TYPES:
                return at + 2
            if kind not in (0x8100, 0x88A8, 0x9100):
                return None
            at += 4
        return None
    if link == 113:                             # Linux "any" interface
        return 16 if len(b) >= 16 and (b[14] << 8) | b[15] in _IP_TYPES else None
    if link == 276:                             # the same, version 2
        return 20 if len(b) >= 20 and (b[0] << 8) | b[1] in _IP_TYPES else None
    if link in (12, 14, 101, 228, 229):         # no link header
        return 0
    if link in (0, 108):                        # BSD loopback: four bytes of address family
        return 4
    raise CaptureError(f"unsupported capture link type {link}")


def decode_frame(b: bytes, link: int, ts: float) -> tuple[Packet | None, str | None, bytes]:
    """(packet, None, the captured payload), or (None, reason, the captured IP bytes)."""
    at = ip_offset(b, link)
    if at is None:
        return None, "not_ip", b""
    ip = b[at:]
    p, why, data = decode(ip, ts)
    if p is None:
        return None, why, ip
    # Short Ethernet frames are padded, and the padding is not part of the packet
    return p, None, ip[data:p.length]


# ------------------------------------------------------------------ capture files
def _read(f: BinaryIO, n: int) -> bytes:
    """Exactly ``n`` bytes, or fewer only at the end. A live pipe can return part of a record."""
    out = f.read(n)
    while out and len(out) < n:
        more = f.read(n - len(out))
        if not more:
            break
        out += more
    return out or b""


def read_capture(f: BinaryIO) -> Iterator[tuple[float, int, bytes]]:
    """Yield (time, link type, captured bytes). A record cut short at the end is ignored."""
    magic = _read(f, 4)
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _pcapng(f)
        return
    formats = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
               b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
    if magic not in formats:
        raise CaptureError("not a pcap or pcapng file")
    order, unit = formats[magic]
    head = _read(f, 20)
    if len(head) < 20:
        raise CaptureError("the capture file header is incomplete")
    link = struct.unpack(order + "I", head[16:])[0] & 0x0FFFFFFF
    record = struct.Struct(order + "IIII")
    while len(h := _read(f, 16)) == 16:
        sec, frac, kept, _ = record.unpack(h)
        if kept > MAX_RECORD:
            raise CaptureError(f"a record claims {kept} bytes: the capture file is damaged")
        data = _read(f, kept)
        if len(data) < kept:
            return
        yield sec + frac / unit, link, data


def _pcapng(f: BinaryIO) -> Iterator[tuple[float, int, bytes]]:
    order, interfaces, kind = "<", [], b"\x0a\x0d\x0d\x0a"
    while True:
        if kind == b"\x0a\x0d\x0d\x0a":         # a section sets the byte order and resets interfaces
            h = _read(f, 8)
            if len(h) < 8:
                return
            if h[4:] == b"\x4d\x3c\x2b\x1a":
                order = "<"
            elif h[4:] == b"\x1a\x2b\x3c\x4d":
                order = ">"
            else:
                raise CaptureError("the pcapng section header is damaged")
            total, used, interfaces, code = struct.unpack(order + "I", h[:4])[0], 12, [], None
        else:
            h = _read(f, 4)
            if len(h) < 4:
                return
            total, used, code = struct.unpack(order + "I", h)[0], 8, struct.unpack(order + "I", kind)[0]
        if total < used + 4 or total % 4 or total > MAX_BLOCK:
            raise CaptureError("a pcapng block has an impossible size")
        body = _read(f, total - used)
        if len(body) < total - used:
            return
        body = body[:-4]                        # the size is repeated at the end
        if code == 1 and len(body) >= 8:
            if len(interfaces) >= 4096:
                raise CaptureError("too many interfaces")
            interfaces.append((struct.unpack(order + "H", body[:2])[0], _resolution(body[8:], order)))
        elif code == 6 and len(body) >= 20:
            i, high, low, kept, _ = struct.unpack(order + "IIIII", body[:20])
            if i >= len(interfaces) or kept > MAX_RECORD or 20 + kept > len(body):
                raise CaptureError("a pcapng packet block is damaged")
            link, unit = interfaces[i]
            yield ((high << 32) | low) / unit, link, body[20:20 + kept]
        kind = _read(f, 4)
        if len(kind) < 4:
            return


def _resolution(options: bytes, order: str) -> float:
    at = 0
    while at + 4 <= len(options):
        code, n = struct.unpack(order + "HH", options[at:at + 4])
        if code == 0:
            break
        if code == 9 and n == 1 and at + 5 <= len(options):
            v = options[at + 4]
            if (v & 127) > (63 if v & 128 else 18):
                raise CaptureError("the pcapng time resolution is not valid")
            return float(2 ** (v & 127) if v & 128 else 10 ** v)
        at += 4 + n + (-n % 4)
    return 1e6
