"""TLS and QUIC metadata: correct on real handshakes, and never broken by bad input."""
import random
import ssl
import time

import pytest

from ngfw.dataplane.flowtracker import FlowTracker, Packet
from ngfw.dataplane.tls_meta import (EncryptedMeta, client_hello, grease, ja4, quic_long_header, server_hello)
from ngfw.models import encrypted as enc


def real_hello(alpn=("h2", "http/1.1"), sni="example.com") -> bytes:
    """A ClientHello made by this machine's OpenSSL, as Python's ssl module sends it."""
    ctx = ssl.create_default_context()
    if alpn:
        ctx.set_alpn_protocols(list(alpn))
    out = ssl.MemoryBIO()
    s = ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname=sni)
    with pytest.raises(ssl.SSLWantReadError):
        s.do_handshake()
    return out.read()


def handshake_pair() -> tuple[bytes, bytes]:
    """A real ClientHello and the ServerHello flight that answers it (in memory, no network)."""
    import os
    import subprocess
    import tempfile
    d = tempfile.mkdtemp()
    key, cert = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=t"], check=True, capture_output=True)
    sc = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sc.load_cert_chain(cert, key)
    cc = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cc.check_hostname, cc.verify_mode = False, ssl.CERT_NONE
    c_in, c_out, s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    c = cc.wrap_bio(c_in, c_out, server_hostname="t")
    s = sc.wrap_bio(s_in, s_out, server_side=True)
    with pytest.raises(ssl.SSLWantReadError):
        c.do_handshake()
    hello = c_out.read()
    s_in.write(hello)
    with pytest.raises(ssl.SSLWantReadError):
        s.do_handshake()
    return hello, s_out.read()


# ------------------------------------------------------------------ correct on real handshakes
def test_real_client_hello():
    h = client_hello(real_hello())
    assert not h["truncated"] and h["tls13"] and h["max_version"] == 0x0304
    assert h["alpn"] == ["h2", "http/1.1"] and h["sni_len"] == len("example.com")
    assert h["cipher_count"] > 3 and h["extension_count"] > 5 and 51 in h["extensions"] and h["key_share"]
    assert h["ja4"].startswith("t13d") and h["ja4"][4:8].isdigit() and h["ja4"][6:8] == f"{h['extension_count']:02d}"
    assert h["ja4"][8:10] == "h2" and len(h["ja3"]) == 32
    assert "example.com" not in repr(h)                     # the server name itself is never kept


def test_fingerprint_changes_with_the_client_but_not_with_the_name_or_random():
    a, b = client_hello(real_hello(sni="a.example")), client_hello(real_hello(sni="bb.example.org"))
    assert a["ja4"] == b["ja4"]                             # random, session id and name length do not matter
    no_alpn = client_hello(real_hello(alpn=None))
    assert no_alpn["ja4"] != a["ja4"] and no_alpn["ja4"][8:10] == "00"
    no_sni = client_hello(real_hello(sni=None))
    assert no_sni["ja4"][3] == "i" and no_sni["sni_len"] == 0


def test_server_hello():
    _, flight = handshake_pair()
    s = server_hello(flight)
    assert s["version"] == 0x0304 and s["cipher"] in (0x1301, 0x1302, 0x1303) and not s["hello_retry"]
    assert 43 in s["extensions"] and 51 in s["extensions"]


def test_hello_split_over_segments_and_record_fragments():
    hello = real_hello()
    m = EncryptedMeta()
    for i in range(0, len(hello), 100):                      # five TCP segments
        m.add(1, hello[i:i + 100], 1.0 + i / 1000, "tcp")
    assert m.summary()["ja4"] == client_hello(hello)["ja4"]
    body = hello[5:]                                         # the same handshake in two TLS records
    two = b"\x16\x03\x01" + (100).to_bytes(2, "big") + body[:100] + \
        b"\x16\x03\x01" + (len(body) - 100).to_bytes(2, "big") + body[100:]
    assert client_hello(two)["ja4"] == client_hello(hello)["ja4"]


def test_grease_is_ignored():
    assert grease(0x0A0A) and grease(0xFAFA) and not grease(0x0A1A) and not grease(0x1301)
    h = client_hello(real_hello())
    with_grease = dict(h, ciphers=[0x2A2A] + h["ciphers"], extensions=[0x3A3A] + h["extensions"])
    assert ja4(with_grease) == h["ja4"]


def quic_initial(version=1, dcid=8, scid=8, token=b"", size=1200) -> bytes:
    first = 0xC0 if version != 0x6B3343CF else 0xD0        # Initial type is 0 in v1, 1 in v2
    head = bytes([first]) + version.to_bytes(4, "big") + bytes([dcid]) + b"\x11" * dcid + bytes([scid]) + \
        b"\x22" * scid + bytes([len(token)]) + token + b"\x44\xb0"
    return head + b"\0" * (size - len(head))


def test_quic_headers():
    q = quic_long_header(quic_initial())
    assert q["type"] == "initial" and q["version"] == 1 and (q["dcid_len"], q["scid_len"]) == (8, 8)
    assert quic_long_header(quic_initial(0x6B3343CF, token=b"tok"))["type"] == "initial"
    assert quic_long_header(quic_initial(token=b"abc"))["token_len"] == 3
    assert quic_long_header(b"\x80\0\0\0\0\x08" + b"\x01" * 8 + b"\0")["type"] == "version_negotiation"
    g = quic_long_header(b"\x0d" + b"\x01" * 8 + b"Q043" + b"\0" * 20)
    assert g["gquic"] == "Q043"
    assert quic_long_header(b"\x40" + b"\0" * 30) is None      # short header: nothing in the clear
    assert quic_long_header(quic_initial(dcid=21)) is None      # longer than version 1 allows
    dns = b"\xc7\x41\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x04test\x00\x00\x01\x00\x01"
    assert quic_long_header(dns) is None                        # a DNS query ID can look like a long header


# ------------------------------------------------------------------ bad input
def test_truncated_hello_keeps_what_it_can_and_gives_no_fingerprint():
    hello = real_hello()
    for cut in range(0, len(hello)):
        h = client_hello(hello[:cut])
        assert h is None or (h["truncated"] and h["ja4"] is None and h["ja3"] is None)
    assert client_hello(hello[:200])["cipher_count"] > 0          # a 256-byte capture still shows the ciphers


def test_fuzz_parsers_never_raise_and_stay_bounded():
    rng = random.Random(7)
    hello, flight = handshake_pair()
    seeds = [hello, flight, real_hello(), quic_initial(), quic_initial(0x6B3343CF, token=b"x" * 30)]
    started = time.perf_counter()
    for i in range(6000):
        b = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 12)):
            op = rng.random()
            at = rng.randrange(len(b)) if b else 0
            if op < 0.5 and b:
                b[at] = rng.randrange(256)                       # flip a byte, often a length
            elif op < 0.7:
                del b[at:at + rng.randint(1, 40)]
            elif op < 0.85:
                b[at:at] = rng.randbytes(rng.randint(1, 40))
            else:
                b = b[:at]
        b = bytes(b)
        h = client_hello(b)
        if h is not None:
            assert len(h["extensions"]) <= 64 and len(h["ciphers"]) <= 64 and len(h["alpn"]) <= 8
            assert all(a.isprintable() and len(a) <= 32 for a in h["alpn"])
        server_hello(b)
        quic_long_header(b)
        m = EncryptedMeta()
        for part in (b[:300], b[300:]):
            m.add(rng.choice([1, -1]), part, 0.0, rng.choice(["tcp", "udp"]))
        m.summary()
    assert time.perf_counter() - started < 30


@pytest.mark.parametrize("raw", [
    b"", b"\x16", b"\x16\x03\x01\x00\x00", b"\x16\x03\x01\xff\xff\x01", b"\x17\x03\x03\x00\x10" + b"\0" * 16,
    b"\x16\x03\x01\x00\x05\x01\xff\xff\xff\x03",           # a handshake that claims 16 MB
    b"\x16\x03\x01\x00\x30\x01\x00\x00\x2c\x03\x03" + b"\0" * 32 + b"\xff",   # session id longer than the data
    b"\x16\x09\x01\x00\x05\x01\x00\x00\x01\x03",           # not a TLS version
])
def test_malformed_hellos(raw):
    h = client_hello(raw)
    assert h is None or (h["truncated"] and h["ja4"] is None)
    assert server_hello(raw) is None or server_hello(raw)["truncated"]


def test_meta_looks_at_a_fixed_number_of_packets():
    m = EncryptedMeta()
    for _ in range(100):
        m.add(1, b"\x17\x03\x03\x00\x10" + b"x" * 16, 0.0, "tcp")
        m.add(-1, b"y" * 50, 0.0, "tcp")
    assert m.done and m.summary() is None and m.client is None


# ------------------------------------------------------------------ the flow tracker hook
def _tcp(ts, src, dst, sport, dport, payload=b"", **flags):
    return Packet(ts, src, dst, sport, dport, "tcp", 40 + len(payload), payload=len(payload), **flags)


def test_tracker_attaches_metadata_only_when_asked():
    hello, flight = handshake_pair()
    pkts = [(_tcp(0.0, "10.0.0.1", "10.0.0.2", 5000, 443, syn=True), b""),
            (_tcp(0.01, "10.0.0.2", "10.0.0.1", 443, 5000, syn=True, ack=True), b""),
            (_tcp(0.02, "10.0.0.1", "10.0.0.2", 5000, 443, ack=True), b""),
            (_tcp(0.03, "10.0.0.1", "10.0.0.2", 5000, 443, hello, ack=True, psh=True), hello),
            (_tcp(0.05, "10.0.0.2", "10.0.0.1", 443, 5000, flight, ack=True, psh=True), flight),
            (_tcp(0.06, "10.0.0.1", "10.0.0.2", 5000, 443, ack=True, fin=True), b""),
            (_tcp(0.07, "10.0.0.2", "10.0.0.1", 443, 5000, ack=True, fin=True), b"")]
    for on in (True, False):
        t = FlowTracker(encrypted_meta=on)
        done = [t.observe(p, b)[1] for p, b in pkts]
        flow = done[-1]
        if on:
            e = flow["encrypted"]
            assert e["kind"] == "tls" and e["ja4"] == client_hello(hello)["ja4"]
            assert e["server"]["version"] == 0x0304 and e["handshake_ms"] == pytest.approx(20, abs=1)
        else:
            assert "encrypted" not in flow
        assert flow["features"]["fwd_data_bytes"] == len(hello)       # the flow features do not change


def test_tracker_quic_flow():
    t = FlowTracker(encrypted_meta=True)
    init = quic_initial()
    t.observe(Packet(0.0, "10.0.0.1", "10.0.0.2", 5000, 443, "udp", 28 + len(init), payload=len(init)), init)
    t.observe(Packet(0.02, "10.0.0.2", "10.0.0.1", 443, 5000, "udp", 1228, payload=1200), quic_initial(scid=0))
    e = t.prune_idle(1e9)[0]["encrypted"]
    assert e["kind"] == "quic" and e["quic_type"] == "initial" and e["initial_sizes"] == [1200]
    assert enc.fingerprint({"encrypted": e}) == "q00000001_8_8_1200"


# ------------------------------------------------------------------ detectors
def flow(ts, src="c", dst="s", up=500, down=5000, ja="t13d1812h2_a_b", port=443):
    return {"src_ip": src, "dst_ip": dst, "dst_port": port, "ts": ts,
            "features": {"fwd_data_bytes": up, "bwd_data_bytes": down, "fwd_pkts": 5, "bwd_pkts": 5,
                         "duration_ms": 50, "iat_mean_ms": 5, "iat_max_ms": 20},
            "packet_sizes": [60, -60, 52], "encrypted": {"kind": "tls", "ja4": ja, "cipher_count": 18}}


def test_fingerprint_baseline():
    base = enc.FingerprintBaseline().fit([flow(i, src="c") for i in range(25)] + [flow(0, src="d", ja="other")])
    assert base.check(flow(0, src="c")) is None
    assert base.check(flow(0, src="c", ja="never")) == "new_network"
    assert base.check(flow(0, src="c", ja="other")) == "new_client"
    assert base.check(flow(0, src="d", ja="t13d1812h2_a_b")) is None       # too little history for "new_client"
    assert base.check(flow(0, src="c", ja=None)) is None


def test_beacon_detector():
    rng = random.Random(1)
    d = enc.BeaconDetector()
    hits = [d.observe(flow(i * 5 + rng.uniform(-0.5, 0.5))) for i in range(12)]
    assert not any(hits[:7]) and all(hits[7:])
    d = enc.BeaconDetector()
    t = 0.0
    for _ in range(40):                                      # irregular, like a person
        t += rng.expovariate(1 / 5)
        assert d.observe(flow(t)) is None
    d = enc.BeaconDetector()
    assert not any(d.observe(flow(i * 0.2)) for i in range(30))   # a burst of parallel requests is not a beacon


def test_volume_rule():
    v = enc.VolumeRule()
    assert not any(v.observe(flow(i, up=400_000, down=1000)) for i in range(12))
    assert v.observe(flow(13, up=400_000, down=1000))         # 5.2 MB up within 300 s
    v = enc.VolumeRule()
    assert not any(v.observe(flow(i * 400, up=2_000_000, down=1000)) for i in range(10))   # spread out
    v = enc.VolumeRule()
    assert not any(v.observe(flow(i, up=2_000_000, down=2_000_000)) for i in range(10))    # two-way


def test_anomaly_model_and_analyzer():
    rng = random.Random(3)
    normal = [flow(i, up=rng.randint(300, 900), down=rng.randint(3000, 60000)) for i in range(600)]
    model = enc.EncryptedAnomalyModel().fit(normal[:400])
    model.calibrate(normal[400:])
    assert (model.score(normal[400:]) > model.threshold).mean() <= 0.001 + 1e-9
    odd = flow(1000, up=4_000_000, down=200)
    assert model.score([odd])[0] > model.threshold
    base = enc.FingerprintBaseline().fit(normal)
    out = enc.EncryptedAnalyzer(base, model).analyze(normal[400:410] + [odd, flow(1001, ja="new")])
    assert all(o["verdict"] == "benign" for o in out[:10])
    assert out[10]["verdict"] == "anomalous" and out[10]["category"] == "EXFILTRATION"
    assert out[11]["fingerprint"] == "new_network" and out[11]["category"] == "UNKNOWN_CLIENT"
