"""PCAP -> CogniSecure flows (tabular + packet sequence + TLS metadata).

Works on real captures (tcpdump / Wireshark / Zeek-rotated pcaps). Only headers and the
cleartext TLS ClientHello / Certificate-independent handshake fields are read; encrypted
payload is never touched.

  python -m ngfw.capture.pcap_flows capture.pcap --post http://localhost:8000/api/v1/flows
"""
from __future__ import annotations

import argparse
import json
import math
import os
import struct
import urllib.request
from collections import Counter, defaultdict



GREASE = {0x0a0a + 0x1010 * i for i in range(16)}


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


def parse_client_hello(payload: bytes) -> dict | None:
    """Minimal TLS ClientHello parser -> cipher count, extension count, SNI, TLS1.3 support."""
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        p = 9 + 2 + 32  # record(5)+hs header(4)+version(2)+random(32)
        sid_len = payload[p]
        p += 1 + sid_len
        cs_len = struct.unpack("!H", payload[p:p + 2])[0]
        ciphers = [struct.unpack("!H", payload[p + 2 + i:p + 4 + i])[0] for i in range(0, cs_len, 2)]
        p += 2 + cs_len
        p += 1 + payload[p]  # compression
        ext_total = struct.unpack("!H", payload[p:p + 2])[0]
        p += 2
        end, exts, sni, tls13 = p + ext_total, [], "", False
        while p + 4 <= end:
            et, el = struct.unpack("!HH", payload[p:p + 4])
            body = payload[p + 4:p + 4 + el]
            exts.append(et)
            if et == 0 and len(body) > 5:
                sni = body[5:5 + struct.unpack("!H", body[3:5])[0]].decode(errors="ignore")
            if et == 43 and b"\x03\x04" in body:
                tls13 = True
            p += 4 + el
        return {"cipher_suites_cnt": len([c for c in ciphers if c not in GREASE]),
                "extensions_cnt": len([e for e in exts if e not in GREASE]), "sni": sni, "tls13": tls13,
                "ja3": f"{','.join(map(str, ciphers))}-{','.join(map(str, exts))}"}
    except (IndexError, struct.error):
        return None


def packets(pcap_path: str, skipped: Counter | None = None):
    """Yield (captured payload, Packet) for every packet that can be inspected."""
    from ..dataplane.packet import decode_frame, read_capture
    with open(pcap_path, "rb") as f:
        for ts, link, frame in read_capture(f):
            p, why, payload = decode_frame(frame, link, ts)
            if p is not None:
                yield payload, p
            elif skipped is not None:
                skipped[why] += 1


def extract(pcap_path: str, idle_timeout_s: float = 120.0, skipped: Counter | None = None,
            as_reported: bool = False, encrypted_meta: bool = False) -> list[dict]:
    """Turn a capture into flows with the same tracker as live monitoring.

    Flows are sorted by start time, or with ``as_reported`` kept in the order a live sensor would
    report them. Features that depend on earlier flows need that order.

    TLS handshake details are attached as ``tls`` for investigation. They are not model features,
    because live capture does not provide them. With ``encrypted_meta`` each TLS or QUIC flow also
    gets ``encrypted`` (:mod:`ngfw.dataplane.tls_meta`), read by the flow tracker itself.
    """
    from ..dataplane.flowtracker import FlowTracker
    tracker = FlowTracker(idle_timeout_s=idle_timeout_s, encrypted_meta=encrypted_meta)
    out: list[dict] = []
    hello: dict[tuple, dict] = {}
    last_prune = None
    for body, p in packets(pcap_path, skipped):
        if last_prune is None or p.ts - last_prune >= 2:        # live monitoring prunes every 2 s
            out.extend(tracker.prune_idle(p.ts))
            last_prune = p.ts
        if p.proto == "tcp" and p.data and len(hello) < 50_000:
            if body[:1] == b"\x16" and (info := parse_client_hello(body)):
                hello[(p.src, p.dst, p.dport, round(p.ts, 1))] = info
        done = tracker.observe(p, body if encrypted_meta else None)[1]
        if done:
            out.append(done)
    out.extend(tracker.prune_idle(float("inf")))
    if not as_reported:
        out.sort(key=lambda f: f["ts"])
    for n, f in enumerate(out):
        f["flow_id"] = f"pcap-{n}"
    by_pair: dict[tuple, dict] = {}
    for (src, dst, port, _), info in hello.items():
        by_pair[(src, dst, port)] = info
    for f in out:
        info = by_pair.get((f["src_ip"], f["dst_ip"], f["dst_port"]))
        if info:
            f["tls"] = info
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--post", help="API endpoint to send flows to")
    ap.add_argument("--batch", type=int, default=200)
    a = ap.parse_args()
    flows = extract(a.pcap)
    print(f"extracted {len(flows)} flows")
    if a.post:
        verdicts = defaultdict(int)
        for i in range(0, len(flows), a.batch):
            req = urllib.request.Request(a.post, json.dumps(flows[i:i + a.batch]).encode(),
                                         {"Content-Type": "application/json",
                                          "X-API-Key": os.getenv("NGFW_API_KEY", "")})
            for ev in json.loads(urllib.request.urlopen(req).read()):
                verdicts[(ev.get("label"), ev.get("action"))] += 1
        for k, v in sorted(verdicts.items(), key=lambda kv: -kv[1]):
            print(k, v)
    else:
        print(json.dumps(flows[:3], indent=1))


if __name__ == "__main__":
    main()
