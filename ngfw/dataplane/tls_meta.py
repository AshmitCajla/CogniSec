"""Metadata of encrypted connections (TLS and QUIC), read without decrypting anything.

Only fields that are sent in the clear are read:

* the TLS **ClientHello**: versions, how many cipher suites, which extensions, ALPN, the *length* of
  the server name (never the name itself), supported and key-share groups, and a JA4-style and a
  JA3 fingerprint;
* the TLS **ServerHello**: the chosen version and cipher suite, and its extensions;
* the **QUIC long header** of Initial packets: version, connection-ID lengths, token length and size.
  The QUIC Initial payload is protected with keys that anyone can derive from the header, but this
  module does not do that: nothing here decrypts.

Every input is untrusted. Reads are checked against the bytes that are really there, nothing is
allocated because of a length that a packet claims, and a short or damaged message gives a result
marked ``truncated`` (or None), never an exception. A ClientHello split over several TCP segments
is joined from at most :data:`MAX_HELLO` bytes of the first few client packets.

Standard library only, like :mod:`ngfw.dataplane.packet`.
"""
from __future__ import annotations

import hashlib

MAX_HELLO = 8192          # bytes of a handshake that we keep; a real ClientHello is under 2 KB (3 KB post-quantum)
MAX_SEGMENTS = 6          # client and server packets looked at per flow
MAX_ALPN = 8
MAX_LIST = 64             # ciphers, extensions or groups kept per message
QUIC_V1, QUIC_V2 = 0x00000001, 0x6B3343CF


def known_quic_version(v: int) -> bool:
    """Published QUIC versions, IETF drafts, Google and Facebook versions, and RFC 9000 reserved ones.

    Any UDP packet whose first bit is set looks like a long header (a DNS query ID often does), so
    a packet only counts as QUIC if its version is one of these.
    """
    return (v in (QUIC_V1, QUIC_V2) or v >> 8 == 0xFF0000 or v >> 16 in (0x5130, 0x5430)    # draft-xx, Q0xx, T0xx
            or v >> 4 == 0xFACEB00 or (v & 0x0F0F0F0F) == 0x0A0A0A0A)
TLS_EXT_SNI, TLS_EXT_GROUPS, TLS_EXT_POINTS, TLS_EXT_SIGALGS, TLS_EXT_ALPN = 0, 10, 11, 13, 16
TLS_EXT_VERSIONS, TLS_EXT_KEY_SHARE, TLS_EXT_ECH, TLS_EXT_PSK = 43, 51, 0xFE0D, 41
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
TLS_VERSIONS = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}


class Short(Exception):
    """The message stops before a field that it says is there."""


def grease(v: int) -> bool:
    """RFC 8701 values, which clients add at random so that servers stay tolerant. Never part of a fingerprint."""
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


class _R:
    """A bounded reader. Every read raises :class:`Short` instead of reading past the end."""

    __slots__ = ("b", "at", "end")

    def __init__(self, b: bytes, at: int = 0, end: int | None = None):
        self.b, self.at = b, at
        self.end = len(b) if end is None else min(end, len(b))

    def left(self) -> int:
        return self.end - self.at

    def u(self, n: int) -> int:
        if self.at + n > self.end:
            raise Short
        v = int.from_bytes(self.b[self.at:self.at + n], "big")
        self.at += n
        return v

    def take(self, n: int) -> bytes:
        if n < 0 or self.at + n > self.end:
            raise Short
        out = self.b[self.at:self.at + n]
        self.at += n
        return out

    def sub(self, n: int) -> "_R":
        """A reader for exactly the next ``n`` bytes. Raises Short if fewer are there."""
        if self.at + n > self.end:
            raise Short
        r = _R(self.b, self.at, self.at + n)
        self.at += n
        return r


def _u16s(r: _R) -> list[int]:
    out = []
    while r.left() >= 2 and len(out) < MAX_LIST:
        out.append(r.u(2))
    return out


def _clean(raw: bytes, limit: int = 32) -> str:
    """Printable text for an ALPN value. Anything else becomes ``?``."""
    return "".join(chr(c) if 33 <= c < 127 else "?" for c in raw[:limit])


# ------------------------------------------------------------------ TLS records
def handshake(data: bytes, kind: int) -> tuple[bytes, bool] | None:
    """The body of the first handshake message of ``kind`` in TLS records, and whether it is complete.

    ``data`` is the start of a TCP stream: one or more records. Returns None if it is not TLS.
    """
    if len(data) < 6 or data[0] != 0x16 or data[1] != 0x03 or data[2] > 0x04:
        return None
    body, at = b"", 0
    while at + 5 <= len(data) and len(body) < MAX_HELLO:            # handshake messages can span records
        if data[at] != 0x16:
            break
        n = int.from_bytes(data[at + 3:at + 5], "big")
        if n == 0 or n > 18_432:                                   # larger than TLS allows: not a record
            return None
        body += data[at + 5:at + 5 + n]
        at += 5 + n
    if len(body) < 4 or body[0] != kind:
        return None
    n = int.from_bytes(body[1:4], "big")
    return body[4:4 + n], len(body) - 4 >= n


def _extensions(r: _R, out: dict, client: bool) -> None:
    """Read extensions. Fills ``out`` with what each one says; raises Short if they are cut off."""
    total = r.u(2)
    ext = r.sub(total)
    while ext.left() > 0:
        kind, n = ext.u(2), ext.u(2)
        if len(out["extensions"]) < MAX_LIST:
            out["extensions"].append(kind)
        body = ext.sub(n)
        if kind == TLS_EXT_SNI and client:
            names = body.sub(body.u(2))
            if names.u(1) == 0:
                out["sni_len"] = names.u(2)                      # how long the name is; the name is not kept
        elif kind == TLS_EXT_ALPN and client:
            protos = body.sub(body.u(2))
            while protos.left() > 0 and len(out["alpn"]) < MAX_ALPN:
                out["alpn"].append(_clean(protos.take(protos.u(1))))
        elif kind == TLS_EXT_VERSIONS:
            if client:
                out["versions"] = [v for v in _u16s(body.sub(body.u(1))) if not grease(v)]
            else:
                out["version"] = body.u(2)
        elif kind == TLS_EXT_GROUPS and client:
            out["groups"] = [v for v in _u16s(body.sub(body.u(2))) if not grease(v)]
        elif kind == TLS_EXT_POINTS and client:
            out["point_formats"] = list(body.take(min(body.u(1), MAX_LIST)))
        elif kind == TLS_EXT_SIGALGS and client:
            out["sig_algs"] = _u16s(body.sub(body.u(2)))
        elif kind == TLS_EXT_KEY_SHARE:
            if client:
                shares = body.sub(body.u(2))
                while shares.left() > 0 and len(out["key_share"]) < MAX_LIST:
                    group = shares.u(2)
                    shares.take(shares.u(2))
                    if not grease(group):
                        out["key_share"].append(group)
            elif body.left() >= 2:
                out["key_share"] = [body.u(2)]
        elif kind == TLS_EXT_ECH:
            out["ech"] = True
        elif kind == TLS_EXT_PSK:
            out["psk"] = True


def client_hello(data: bytes) -> dict | None:
    """Fields of a TLS ClientHello, from the start of the client's TCP stream. None if it is not one.

    ``truncated`` is True when the message is cut off (for example by a short capture length). The
    fields read before the cut are kept, but ``ja4`` and ``ja3`` are only given for a complete message.
    """
    found = handshake(data, 1)
    if found is None:
        return None
    body, complete = found
    out = {"record_version": int.from_bytes(data[1:3], "big"), "legacy_version": 0, "versions": [],
           "ciphers": [], "extensions": [], "alpn": [], "sni_len": 0, "groups": [], "point_formats": [],
           "sig_algs": [], "key_share": [], "session_id_len": 0, "ech": False, "psk": False, "truncated": False}
    r = _R(body)
    try:
        out["legacy_version"] = r.u(2)
        r.take(32)                                              # random
        out["session_id_len"] = r.u(1)
        r.take(out["session_id_len"])
        out["ciphers"] = _u16s(r.sub(r.u(2)))
        r.take(r.u(1))                                          # compression methods
        if r.left() > 0:
            _extensions(r, out, client=True)
    except Short:
        out["truncated"] = True
    if not complete:
        out["truncated"] = True
    out["cipher_count"] = len([c for c in out["ciphers"] if not grease(c)])
    out["extension_count"] = len([e for e in out["extensions"] if not grease(e)])
    out["tls13"] = 0x0304 in out["versions"]
    out["max_version"] = max(out["versions"] or [out["legacy_version"]])
    out["ja4"] = None if out["truncated"] else ja4(out)
    out["ja3"] = None if out["truncated"] else ja3(out)
    return out


def server_hello(data: bytes) -> dict | None:
    """Fields of a TLS ServerHello, from the start of the server's TCP stream. None if it is not one."""
    found = handshake(data, 2)
    if found is None:
        return None
    body, complete = found
    out = {"legacy_version": 0, "version": 0, "cipher": None, "extensions": [], "key_share": [],
           "hello_retry": False, "truncated": not complete, "alpn": [], "sni_len": 0, "ech": False, "psk": False}
    r = _R(body)
    try:
        out["legacy_version"] = r.u(2)
        out["hello_retry"] = r.take(32) == HRR_RANDOM
        r.take(r.u(1))
        out["cipher"] = r.u(2)
        r.u(1)
        if r.left() > 0:
            _extensions(r, out, client=False)
    except Short:
        out["truncated"] = True
    out["version"] = out["version"] or out["legacy_version"]
    for k in ("alpn", "sni_len"):
        del out[k]
    return out


# ------------------------------------------------------------------ fingerprints
def _h12(items: list[str]) -> str:
    return hashlib.sha256(",".join(items).encode()).hexdigest()[:12] if items else "000000000000"


def ja4(h: dict, quic: bool = False) -> str:
    """A fingerprint of a ClientHello in the format of JA4 (FoxIO, BSD-3-Clause).

    ``t13d1516h2_<ciphers>_<extensions and signature algorithms>``: protocol, highest version, whether
    a server name is sent, how many ciphers and extensions, the first and last character of the first
    ALPN value, then truncated SHA-256 hashes of the sorted ciphers, and of the sorted extensions
    (without SNI and ALPN) followed by the signature algorithms in order. GREASE is ignored.
    """
    ciphers = sorted(f"{c:04x}" for c in h["ciphers"] if not grease(c))
    exts = [e for e in h["extensions"] if not grease(e)]
    alpn = h["alpn"][0] if h["alpn"] else ""
    a = (("q" if quic else "t") + TLS_VERSIONS.get(h["max_version"], "00") + ("d" if h["sni_len"] else "i")
         + f"{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}"
         + ((alpn[0] + alpn[-1]) if alpn else "00"))
    rest = ",".join(sorted(f"{e:04x}" for e in exts if e not in (TLS_EXT_SNI, TLS_EXT_ALPN)))
    sigs = ",".join(f"{s:04x}" for s in h["sig_algs"])
    b = hashlib.sha256((rest + ("_" + sigs if sigs else "")).encode()).hexdigest()[:12] if rest else "000000000000"
    return f"{a}_{_h12(ciphers)}_{b}"


def ja3(h: dict) -> str:
    """The classic JA3 hash: MD5 of version, ciphers, extensions, groups and point formats (GREASE removed)."""
    parts = [str(h["legacy_version"])] + ["-".join(str(v) for v in vs if not grease(v)) for vs in
                                          (h["ciphers"], h["extensions"], h["groups"], h["point_formats"])]
    return hashlib.md5(",".join(parts).encode(), usedforsecurity=False).hexdigest()


# ------------------------------------------------------------------ QUIC
def _varint(r: _R) -> int:
    first = r.u(1)
    n = 1 << (first >> 6)
    v = first & 0x3F
    for _ in range(n - 1):
        v = (v << 8) | r.u(1)
    return v


def quic_long_header(data: bytes) -> dict | None:
    """Fields of a QUIC long-header packet (RFC 9000/9369), or of an older Google QUIC packet. None otherwise.

    Short-header packets carry almost nothing in the clear, so they are not read.
    """
    if len(data) < 7:
        return None
    b0 = data[0]
    # Google QUIC before version Q046: flags, an 8-byte connection ID, then 'Q0xx'
    if b0 & 0x80 == 0 and b0 & 0x09 == 0x09 and len(data) >= 13 and data[9:10] == b"Q" and data[10:13].isdigit():
        return {"version": int.from_bytes(data[9:13], "big"), "gquic": data[9:13].decode(), "type": "initial",
                "dcid_len": 8, "scid_len": 0, "token_len": 0, "length": len(data)}
    if b0 & 0x80 == 0:
        return None
    r = _R(data)
    try:
        r.u(1)
        version = r.u(4)
        dcid = r.u(1)
        r.take(dcid)
        scid = r.u(1)
        r.take(scid)
    except Short:
        return None
    if version != 0 and not known_quic_version(version):
        return None
    if (dcid > 20 or scid > 20) and version in (QUIC_V1, QUIC_V2):
        return None                                             # v1 and v2 forbid longer IDs
    out = {"version": version, "gquic": None, "dcid_len": dcid, "scid_len": scid, "token_len": 0, "length": len(data)}
    if version == 0:
        out["type"] = "version_negotiation"
        return out
    if b0 & 0x40 == 0:                                          # the fixed bit is 1 in every QUIC version we know
        return None
    t = (b0 >> 4) & 3
    if version == QUIC_V2:
        t = {1: 0, 2: 1, 3: 2, 0: 3}[t]                         # RFC 9369 renumbers the types
    out["type"] = ("initial", "0rtt", "handshake", "retry")[t]
    if t == 0:
        try:
            out["token_len"] = _varint(r)
        except Short:
            pass
    return out


# ------------------------------------------------------------------ per flow
class EncryptedMeta:
    """What one flow shows in the clear. Feed it the first payloads in each direction.

    It stops looking after :data:`MAX_SEGMENTS` packets each way, so its cost per flow is fixed.
    """

    __slots__ = ("kind", "client", "server", "hello", "shello", "quic", "quic_sizes", "seen", "first_ts",
                 "hello_ts", "shello_ts", "done")

    def __init__(self) -> None:
        self.kind: str | None = None        # "tls" | "quic"
        self.client: bytes | None = b""         # None once that side is known not to start with a hello
        self.server: bytes | None = b""
        self.hello: dict | None = None
        self.shello: dict | None = None
        self.quic: dict | None = None
        self.quic_sizes: list[int] = []     # sizes of client long-header packets (Initial padding, 0-RTT)
        self.seen = [0, 0]
        self.first_ts: float | None = None
        self.hello_ts: float | None = None
        self.shello_ts: float | None = None
        self.done = False

    def add(self, direction: int, payload: bytes, ts: float, proto: str) -> None:
        if self.done or not payload:
            return
        if self.first_ts is None:
            self.first_ts = ts
        side = 0 if direction > 0 else 1
        self.seen[side] += 1
        if proto == "udp":
            q = quic_long_header(payload)
            if q is not None:
                self.kind = "quic"
                if side == 0:
                    if self.quic is None:
                        self.quic, self.hello_ts = q, ts
                    if len(self.quic_sizes) < MAX_SEGMENTS:
                        self.quic_sizes.append(len(payload))
                elif self.shello_ts is None:
                    self.shello_ts = ts
        else:
            # A TLS stream starts with a handshake record (0x16). Anything else: this side has no hello.
            if side == 0 and self.hello is None and self.client is not None and len(self.client) < MAX_HELLO:
                self.client += payload[:MAX_HELLO - len(self.client)]
                h = client_hello(self.client)
                if h is not None:
                    self.kind = "tls"
                    if self.hello_ts is None:
                        self.hello_ts = ts
                    if not h["truncated"] or self.seen[0] >= MAX_SEGMENTS:
                        self.hello, self.client = h, b""
                elif self.client[:1] != b"\x16" or len(self.client) >= 9:
                    self.client = None
            elif side == 1 and self.shello is None and self.server is not None and len(self.server) < MAX_HELLO:
                self.server += payload[:MAX_HELLO - len(self.server)]
                s = server_hello(self.server)
                if s is not None:
                    if self.shello_ts is None:
                        self.shello_ts = ts
                    if not s["truncated"] or self.seen[1] >= MAX_SEGMENTS:
                        self.shello, self.server = s, b""
                elif self.server[:1] != b"\x16" or len(self.server) >= 9:
                    self.server = None
        if self.seen[0] >= MAX_SEGMENTS and self.seen[1] >= MAX_SEGMENTS:
            self.done = True
        if self.client is None and self.server is None and self.kind is None:
            self.done = True
        if self.kind == "tls" and self.hello is not None and self.shello is not None:
            self.done = True

    def summary(self) -> dict | None:
        """A JSON-friendly record of the flow's clear-text metadata, or None if it showed none."""
        if self.kind is None:
            return None
        if self.kind == "tls" and self.hello is None and self.client:
            self.hello = client_hello(self.client)          # cut off by the end of the flow
        out: dict = {"kind": self.kind}
        h, s = self.hello, self.shello
        if h:
            out.update(tls_version=h["max_version"], tls13=h["tls13"], cipher_count=h["cipher_count"],
                       extension_count=h["extension_count"], extensions=[e for e in h["extensions"] if not grease(e)],
                       alpn=h["alpn"], sni_len=h["sni_len"], groups=h["groups"], key_share=h["key_share"],
                       session_id_len=h["session_id_len"], ech=h["ech"], psk=h["psk"], truncated=h["truncated"],
                       ja4=h["ja4"], ja3=h["ja3"])
        if s:
            out["server"] = {"version": s["version"], "cipher": s["cipher"], "hello_retry": s["hello_retry"],
                             "extensions": [e for e in s["extensions"] if not grease(e)], "truncated": s["truncated"]}
        if self.quic:
            q = self.quic
            out.update(quic_version=q["version"], gquic=q["gquic"], quic_type=q["type"], dcid_len=q["dcid_len"],
                       scid_len=q["scid_len"], token_len=q["token_len"], initial_sizes=list(self.quic_sizes))
        if self.hello_ts is not None and self.shello_ts is not None and self.shello_ts >= self.hello_ts:
            out["handshake_ms"] = round((self.shello_ts - self.hello_ts) * 1000, 3)
        return out
