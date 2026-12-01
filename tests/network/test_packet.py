"""Our packet parser, compared with Scapy as an independent reference, and attacked with bad input."""
import io
import os
import random
import struct
import subprocess
import sys
import time

import pytest

from ngfw.dataplane.packet import (MAX_RECORD, REASONS, CaptureError, decode, decode_frame, ip_offset, read_capture,
                                   source)

scapy = pytest.importorskip("scapy.all")
import scapy.layers.inet6 as v6  # noqa: E402

from tests.network.scapy_reference import reference  # noqa: E402

A4, B4, A6, B6 = "192.0.2.1", "198.51.100.2", "2001:db8::1", "2001:db8::2"


def make(rng: random.Random) -> bytes:
    """A random, well-formed packet of any kind that we handle."""
    six = rng.random() < 0.5
    if six:
        ip = scapy.IPv6(src=A6, dst=B6)
        for _ in range(rng.choice([0, 0, 0, 1, 2])):
            ip = ip / rng.choice([lambda: v6.IPv6ExtHdrDestOpt(options=[v6.PadN(optdata=b"\0" * rng.choice([0, 4]))]),
                                  lambda: v6.IPv6ExtHdrHopByHop(), lambda: v6.IPv6ExtHdrRouting(addresses=[A6])])()
        if rng.random() < 0.15:
            ip = ip / v6.IPv6ExtHdrFragment(offset=rng.choice([0, 0, 100]), m=rng.randint(0, 1))
    else:
        options = [scapy.IPOption_NOP()] * rng.choice([0, 0, 4])
        ip = scapy.IP(src=A4, dst=B4, options=options, frag=rng.choice([0] * 8 + [100]), flags=rng.choice(["", "DF", "MF"]))
    data = rng.randbytes(rng.choice([0, 1, 5, 100, 1200]))
    kind = rng.choice(["tcp", "tcp", "tcp", "udp", "udp", "dns", "icmp", "gre"])
    ports = dict(sport=rng.randint(1, 65535), dport=rng.choice([53, 80, 443, rng.randint(1, 65535)]))
    if kind == "tcp":
        opts = rng.choice([[], [("MSS", 1460)], [("NOP", None), ("NOP", None), ("Timestamp", (1, 2))],
                           [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (5, 0)), ("NOP", None), ("WScale", 7)]])
        l4 = scapy.TCP(flags=rng.randint(0, 255), window=rng.randint(0, 65535), options=opts, **ports) / data
    elif kind == "udp":
        l4 = scapy.UDP(**ports) / data
    elif kind == "dns":
        name = ".".join("".join(rng.choices("abcxyz019-", k=rng.randint(1, 20))) for _ in range(rng.randint(1, 5)))
        l4 = scapy.UDP(sport=5000, dport=53) / scapy.DNS(rd=1, qd=scapy.DNSQR(qname=name))
    elif kind == "icmp":
        l4 = (v6.ICMPv6EchoRequest(data=data) if six else scapy.ICMP() / data)
    else:
        l4 = scapy.GRE() / data
    return bytes(ip / l4)


def same(raw: bytes):
    got, why, at = decode(raw, 5.0)
    want, want_why = reference(scapy.IPv6(raw) if raw[0] >> 4 == 6 else scapy.IP(raw))
    if want is not None:
        want.ts = 5.0
    return (got, why) == (want, want_why), (got, why), (want, want_why), at


def test_matches_scapy_on_thousands_of_valid_packets():
    rng, kinds = random.Random(1), {}
    for _ in range(4000):
        raw = make(rng)
        ok, got, want, at = same(raw)
        assert ok, (raw.hex(), got, want)
        kinds[got[0].proto if got[0] else got[1]] = kinds.get(got[0].proto if got[0] else got[1], 0) + 1
        if got[0]:
            assert len(raw) - at == got[0].payload              # where the data starts
    assert set(kinds) == {"tcp", "udp", "icmp", "fragment", "other_protocol"} and min(kinds.values()) > 50, kinds


def test_short_captures_give_the_same_sizes_as_whole_packets():
    """Live capture keeps only the first 256 bytes."""
    rng = random.Random(2)
    for _ in range(500):
        raw = make(rng)
        whole, short = decode(raw)[0], decode(raw[:256])[0]
        if whole and not (whole.dns_query and len(raw) > 256):
            assert whole == short


def test_random_and_damaged_bytes_never_raise_or_hang():
    rng, seen = random.Random(3), set()
    started = time.perf_counter()
    for n in range(60_000):
        if n % 3 == 0:
            raw = rng.randbytes(rng.randint(0, 120))
            raw = bytes([rng.choice([0x45, 0x4F, 0x60, 0x6F, 0x00])]) + raw if n % 2 else raw
        else:
            if n % 30 == 1:
                base = make(rng)
            raw = bytearray(base[:rng.choice([len(base), rng.randint(0, len(base))])])
            for _ in range(rng.randint(0, 4)):
                if raw:
                    raw[rng.randrange(min(len(raw), 80))] = rng.randint(0, 255)
            raw = bytes(raw)
        p, why, at = decode(raw)
        assert (p is None) == (why is not None) and (why is None or why in REASONS)
        source(raw)
        if p:
            assert p.payload >= 0 and 0 < at <= p.length and p.proto in ("tcp", "udp")
            assert p.dns_query is None or (len(p.dns_query) <= 255 and p.dns_query.isprintable())
        seen.add(why or p.proto)
    assert seen >= {"tcp", "udp", "malformed", "fragment", "icmp", "other_protocol", "not_ip"}
    assert time.perf_counter() - started < 30


@pytest.mark.parametrize("raw", [
    b"", b"\x45", b"\x45" + b"\0" * 18, b"\x41" + b"\0" * 40,                       # too short; header too short
    b"\x45\0\0\x0a" + b"\0" * 30, b"\x4f\0\0\x28" + b"\0" * 40,                     # size smaller than the header
    b"\x60" + b"\0" * 20,
    bytes(scapy.IP() / scapy.TCP())[:30],                                           # header cut off
    bytes(scapy.IP() / scapy.TCP(dataofs=15))[:40], bytes(scapy.IP() / scapy.TCP(dataofs=2)),
    b"\x60\0\0\0\0\0\0\x40" + b"\0" * 32,                                           # extension header missing
    b"\x60\0\0\0\xff\xff\x3c\x40" + b"\0" * 32 + b"\x3c\0\0\0\0\0\0\0" * 40,        # endless extension headers
    b"\x60\0\0\0\0\x08\x3c\x40" + b"\0" * 32 + b"\x06\xff\0\0\0\0\0\0",             # an extension longer than the packet
], ids=range(13))
def test_malformed_packets_are_named_and_never_tracked(raw):
    p, why, _ = decode(raw)
    assert p is None and why in ("malformed", "not_ip")


def test_a_packet_quoted_inside_an_icmp_error_is_not_traffic():
    raw = bytes(scapy.IP(src=A4, dst=B4) / scapy.ICMP(type=3) / scapy.IP(src=B4, dst=A4) / scapy.TCP(sport=5, dport=6))
    assert decode(raw)[:2] == (None, "icmp") and source(raw) == A4


# ------------------------------------------------------------------ link layers and files
IP4 = bytes(scapy.IP(src=A4, dst=B4) / scapy.UDP(sport=1, dport=2) / b"hi")
IP6 = bytes(scapy.IPv6(src=A6, dst=B6) / scapy.UDP(sport=1, dport=2) / b"hi")
LINKS = {
    1: lambda ip, e: b"\0" * 12 + e + ip, 113: lambda ip, e: b"\0" * 14 + e + ip, 276: lambda ip, e: e + b"\0" * 18 + ip,
    101: lambda ip, e: ip, 12: lambda ip, e: ip, 0: lambda ip, e: b"\x02\0\0\0" + ip}


@pytest.mark.parametrize("link", LINKS)
@pytest.mark.parametrize("ip,ether", [(IP4, b"\x08\x00"), (IP6, b"\x86\xdd")], ids=["v4", "v6"])
def test_link_types(link, ip, ether):
    p, why, payload = decode_frame(LINKS[link](ip, ether), link, 1.0)
    assert why is None and (p.sport, p.dport, p.payload, payload) == (1, 2, 2, b"hi")


def test_vlan_tags_padding_other_protocols_and_unknown_links():
    tag = b"\x81\x00\x00\x05"
    for tags in (tag, b"\x88\xa8\x00\x09" + tag):
        assert decode_frame(b"\0" * 12 + tags + b"\x08\x00" + IP4, 1, 1.0)[0].payload == 2
    padded = b"\0" * 12 + b"\x08\x00" + IP4 + b"\0" * 20
    assert decode_frame(padded, 1, 1.0)[2] == b"hi"                     # padding is not data
    for bad in (b"", b"\0" * 13, b"\0" * 12 + b"\x08\x06" + b"\0" * 28, b"\0" * 12 + tag * 5 + b"\x08\x00" + IP4):
        assert decode_frame(bad, 1, 1.0)[:2] == (None, "not_ip")
    with pytest.raises(CaptureError, match="link type 147"):
        ip_offset(IP4, 147)


def pcap(order="<", magic=0xA1B2C3D4, link=101, records=((5, 250000, IP4),)):
    out = struct.pack(order + "IHHiIII", magic, 2, 4, 0, 0, 65535, link)
    for s, f, d in records:
        out += struct.pack(order + "IIII", s, f, len(d), len(d)) + d
    return out


class Drip(io.RawIOBase):
    """A live pipe that gives one byte at a time."""

    def __init__(self, data):
        self.data, self.at = data, 0

    def read(self, n=-1):
        out = self.data[self.at:self.at + 1]
        self.at += 1
        return out


@pytest.mark.parametrize("order", "<>")
@pytest.mark.parametrize("magic,frac,ts", [(0xA1B2C3D4, 250000, 5.25), (0xA1B23C4D, 250000000, 5.25)])
def test_pcap_byte_orders_time_units_and_slow_pipes(order, magic, frac, ts):
    data = pcap(order, magic, records=((5, frac, IP4), (6, 0, IP6)))
    for f in (io.BytesIO(data), Drip(data)):
        got = list(read_capture(f))
        assert got == [(pytest.approx(ts), 101, IP4), (6.0, 101, IP6)]


def test_pcapng_matches_scapy(tmp_path):
    path = str(tmp_path / "x.pcapng")
    packets = [scapy.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / scapy.IP(IP4),
               scapy.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / scapy.IPv6(IP6)]
    for i, p in enumerate(packets):
        p.time = 1000.5 + i
    scapy.wrpcapng(path, packets)
    with open(path, "rb") as f:
        got = list(read_capture(f))
    assert [(round(t, 3), link, d) for t, link, d in got] == [(1000.5 + i, 1, bytes(p)) for i, p in enumerate(packets)]


def test_damaged_capture_files_are_refused_or_end_cleanly():
    good = pcap()
    for cut in range(24, len(good)):
        assert list(read_capture(io.BytesIO(good[:cut]))) == []         # a record cut short is ignored
    huge = good[:24] + struct.pack("<IIII", 1, 1, MAX_RECORD + 1, 1)
    section = b"\x0a\x0d\x0d\x0a" + struct.pack("<I", 28) + b"\x4d\x3c\x2b\x1a" + b"\1\0\0\0" + b"\xff" * 8 + struct.pack("<I", 28)

    def block(kind, body):
        n = struct.pack("<I", 12 + len(body))
        return struct.pack("<I", kind) + n + body + n
    iface = struct.pack("<HHI", 1, 0, 0)
    for data in (b"", b"abcd" * 10, good[:10], huge, section + struct.pack("<II", 6, 5), section + struct.pack("<II", 6, 2**31),
                 section + block(6, struct.pack("<IIIII", 0, 0, 0, 4, 4) + b"abcd"),            # no such interface
                 section + block(1, iface) + block(6, struct.pack("<IIIII", 0, 0, 0, 999, 4)),  # longer than its block
                 section + block(1, iface + b"\x09\0\x01\0\x7f\0\0\0"),                         # impossible time unit
                 section + block(1, iface) * 5000):
        with pytest.raises(CaptureError):
            list(read_capture(io.BytesIO(data)))
    rng = random.Random(4)
    for base in (good, section + block(1, iface) + block(6, struct.pack("<IIIII", 0, 0, 5, 4, 4) + b"abcd")):
        for _ in range(3000):
            b = bytearray(base)
            for _ in range(rng.randint(1, 5)):
                b[rng.randrange(len(b))] = rng.randint(0, 255)
            try:
                list(read_capture(io.BytesIO(bytes(b))))
            except CaptureError:
                pass


def test_the_product_does_not_contain_or_load_scapy():
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    for d, _, names in os.walk(os.path.join(root, "ngfw")):
        for n in names:
            if n.endswith(".py"):
                with open(os.path.join(d, n)) as f:
                    assert "import scapy" not in (t := f.read()) and "from scapy" not in t, n
    with open(os.path.join(root, "requirements.lock")) as f:
        assert "scapy" not in f.read().lower()
    code = ("import sys; sys.modules['scapy'] = None\n"
            "import ngfw.capture.live, ngfw.capture.pcap_flows, ngfw.dataplane.nfqueue, ngfw.api.server")
    r = subprocess.run([sys.executable, "-W", "ignore", "-c", code], cwd=root, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


@pytest.mark.parametrize("version", [4, 6])
def test_only_icmp_requests_count_never_replies_or_errors(version):
    """The victim of a ping flood sends as many replies. Counting them got the victim rate-limited."""
    from ngfw.dataplane.packet import icmp_requester
    counted = set()
    for kind in range(256):
        body = bytes([kind, 0, 0, 0, 0, 1, 0, 1]) + b"x" * 8
        if version == 4:
            raw = bytes([0x45, 0]) + (20 + len(body)).to_bytes(2, "big") + bytes(4) + bytes([64, 1, 0, 0]) \
                + bytes([10, 0, 0, 1, 10, 0, 0, 2]) + body
        else:
            raw = bytes([0x60, 0, 0, 0]) + len(body).to_bytes(2, "big") + bytes([58, 64]) \
                + bytes(15) + b"\x01" + bytes(15) + b"\x02" + body
        assert decode(raw)[1] == "icmp"
        if (who := icmp_requester(raw)) is not None:
            assert who == ("10.0.0.1" if version == 4 else "::1")
            counted.add(kind)
        for cut in range(len(raw)):
            icmp_requester(raw[:cut])       # cut short: must not raise
    assert counted == ({8, 13, 15, 17} if version == 4 else {128})


@pytest.mark.parametrize("kind", ["ping", "arp", "malformed"])
def test_a_flood_with_no_tcp_or_udp_cannot_stop_the_passive_sensor(kind, monkeypatch, tmp_path):
    """1,000 pings before any other traffic used to stop the sensor, and the whole service with it."""
    import subprocess

    from ngfw.capture import live
    body = bytes([8, 0, 0, 0, 0, 1, 0, 1])
    ip = bytes([0x45, 0, 0, 28]) + bytes(4) + bytes([64, 1, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]) + body
    frame = bytes(12) + {"ping": b"\x08\x00" + ip, "arp": b"\x08\x06" + bytes(28), "malformed": b"\x08\x00\x41" + bytes(30)}[kind]
    with open(tmp_path / "flood.pcap", "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for _ in range(3000):
            f.write(struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame)
    stats = {}

    class NoSender:
        def __init__(self, url, name, stats):
            self.stats = stats

        def __call__(self, flow):
            pass

        def observe(self, seen):
            pass

        def close(self):
            stats.update(self.stats())

    real = subprocess.Popen
    monkeypatch.setattr(live, "Sender", NoSender)
    monkeypatch.setattr(live.signal, "signal", lambda *a: None)
    monkeypatch.setattr(live.subprocess, "Popen", lambda *a, **k: real(["cat", str(tmp_path / "flood.pcap")], **k))
    monkeypatch.setenv("NGFW_INLINE_ML_POST", "http://127.0.0.1:9/")
    monkeypatch.setenv("CAP_IFACE", "lo")
    live.run()
    assert stats["packets"] == 3000         # it read all of them, not only the first 1,000
