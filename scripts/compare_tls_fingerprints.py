"""Check our ClientHello parser against Wireshark's (an independent implementation of JA4 and JA3).

    python3 scripts/compare_tls_fingerprints.py OUT.json CAPTURE...

Needs Docker and an image with tshark 4.2 or later (``cs-tshark``; see docs/ENCRYPTED_TRAFFIC.md). The
container has no network and reads the capture read-only. Every ClientHello
is compared by (source, source port, destination, destination port). A ClientHello split over several
TCP segments is joined as the flow tracker joins it (in arrival order).
"""
import json
import os
import subprocess
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from ngfw.dataplane.packet import decode_frame, read_capture  # noqa: E402
from ngfw.dataplane.tls_meta import EncryptedMeta, client_hello  # noqa: E402

FIELDS = ["ip.src", "ipv6.src", "tcp.srcport", "ip.dst", "ipv6.dst", "tcp.dstport", "tls.handshake.ja4",
          "tls.handshake.ja3", "tls.handshake.extensions_alpn_str"]


def ours(path: str) -> dict:
    """ClientHellos as the flow tracker reads them: joined from the first client segments of each connection."""
    metas: dict = {}
    with open(path, "rb") as f:
        for ts, link, frame in read_capture(f):
            p, why, payload = decode_frame(frame, link, ts)
            if p is None or p.proto != "tcp" or not payload:
                continue
            key = (p.src, p.sport, p.dst, p.dport)
            m = metas.get(key)
            if m is None:
                if payload[:1] != b"\x16" or len(payload) < 6 or payload[5] != 1:
                    continue
                m = metas[key] = EncryptedMeta()
            m.add(1, payload, ts, "tcp")
    out = {}
    for k, m in metas.items():
        h = m.hello or (client_hello(m.client) if m.client else None)
        if h is not None:
            out[k] = h
    return out


def theirs(path: str) -> dict:
    d, name = os.path.split(os.path.abspath(path))
    cmd = ["docker", "run", "--rm", "--network", "none", "-v", f"{d}:/d:ro", "cs-tshark", "tshark", "-n", "-r",
           f"/d/{name}", "-Y", "tls.handshake.type == 1", "-T", "fields", "-E", "separator=\t", "-E", "occurrence=f"]
    for fld in FIELDS:
        cmd += ["-e", fld]
    text = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    out = {}
    for line in text.splitlines():
        s4, s6, sp, d4, d6, dp, ja4, ja3, alpn = (line.split("\t") + [""] * 9)[:9]
        if sp and dp:
            out.setdefault((s4 or s6, int(sp), d4 or d6, int(dp)), {"ja4": ja4, "ja3": ja3, "alpn": alpn})
    return out


def main() -> None:
    report = {}
    for path in sys.argv[2:]:
        a, b = ours(path), theirs(path)
        c, bad = Counter(), []
        for k, h in a.items():
            if h["truncated"]:
                c["ours_truncated_or_split"] += 1
                continue
            t = b.get(k)
            if t is None:
                c["not_in_tshark"] += 1
                continue
            c["compared"] += 1
            c["ja4_equal"] += h["ja4"] == t["ja4"]
            c["ja3_equal"] += h["ja3"] == t["ja3"]
            c["alpn_equal"] += (h["alpn"][0] if h["alpn"] else "") == t["alpn"]
            if (h["ja4"] != t["ja4"] or h["ja3"] != t["ja3"]) and len(bad) < 10:
                bad.append({"ours": [h["ja4"], h["ja3"]], "tshark": [t["ja4"], t["ja3"]]})
        c["tshark_hellos"] = len(b)
        c["tshark_not_ours"] = len(set(b) - set(a))
        report[os.path.basename(path)] = {**c, "examples_of_differences": bad}
        print(os.path.basename(path), dict(c), flush=True)
    with open(sys.argv[1], "w") as f:
        json.dump(report, f, indent=1)


if __name__ == "__main__":
    main()
