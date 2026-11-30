"""PCAP -> CogniSecure flows (tabular + packet sequence + TLS metadata).

Works on real captures (tcpdump / Wireshark / Zeek-rotated pcaps). Only headers and the
cleartext TLS ClientHello / Certificate-independent handshake fields are read; encrypted
payload is never touched.

  python -m ngfw.capture.pcap_flows capture.pcap --post http://localhost:8000/api/v1/flows

Requires ``scapy`` (pip install scapy).
"""
from __future__ import annotations

import argparse
import json
import math
import os
import struct
import urllib.request
from collections import Counter, defaultdict

import numpy as np

from ..data.schema import SEQ_CHANNELS, SEQ_LEN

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


def extract(pcap_path: str, idle_timeout_s: float = 120.0) -> list[dict]:
    from scapy.all import IP, TCP, UDP, IPv6, PcapReader  # lazy import

    flows: dict = {}
    order: list = []
    for pkt in PcapReader(pcap_path):
        ip = pkt[IP] if IP in pkt else pkt[IPv6] if IPv6 in pkt else None
        if ip is None or not (TCP in pkt or UDP in pkt):
            continue
        # IP length from the header: training sizes have no link header, and captures may be cut
        # short by a snap length.
        size = int(ip.len or len(ip)) if IP in pkt else 40 + int(ip.plen or len(ip) - 40)
        l4 = pkt[TCP] if TCP in pkt else pkt[UDP]
        proto = "tcp" if TCP in pkt else "udp"
        key = (ip.src, ip.dst, l4.sport, l4.dport, proto)
        rkey = (ip.dst, ip.src, l4.dport, l4.sport, proto)
        t = float(pkt.time)
        if rkey in flows and t - flows[rkey]["last"] < idle_timeout_s:
            f, direction = flows[rkey], -1
        else:
            if key not in flows or t - flows[key]["last"] >= idle_timeout_s:
                flows[key] = {"key": key, "first": t, "last": t, "pkts": [], "flags": Counter(), "tls": None,
                              "win": int(l4.window) if proto == "tcp" else 0}
                order.append(flows[key])    # the flow itself: its key may be reused later
            f, direction = flows[key], 1
        gap = (t - f["last"]) * 1000 if f["pkts"] else 0.0
        f["last"] = t
        f["pkts"].append((size, direction, max(0.0, gap)))
        if proto == "tcp":
            fl = int(l4.flags)
            for name, bit in (("syn", 0x02), ("ack", 0x10), ("rst", 0x04), ("fin", 0x01), ("psh", 0x08)):
                if fl & bit:
                    f["flags"][name] += 1
            if f["tls"] is None and direction == 1 and bytes(l4.payload)[:1] == b"\x16":
                f["tls"] = parse_client_hello(bytes(l4.payload))
        elif l4.dport == 443 and f["tls"] is None:
            f["tls"] = {"quic": True}
    ja3_counts = Counter(f["tls"]["ja3"] for f in order if f["tls"] and "ja3" in f["tls"])
    out = []
    for f in order:
        src, dst, sport, dport, proto = f["key"]
        sizes = np.array([p[0] for p in f["pkts"]], float)
        dirs = np.array([p[1] for p in f["pkts"]])
        iats = np.array([p[2] for p in f["pkts"]], float)
        fwd = dirs > 0
        dur = max((f["last"] - f["first"]) * 1000, 0.1)
        ia = iats[1:] if len(iats) > 1 else np.array([0.0])
        cv = ia.std() / (ia.mean() + 1e-6) if len(ia) > 2 else 1.0
        feat = {
            "duration_ms": dur, "fwd_pkts": int(fwd.sum()), "bwd_pkts": int((~fwd).sum()),
            "fwd_bytes": float(sizes[fwd].sum()), "bwd_bytes": float(sizes[~fwd].sum()),
            "pkt_len_mean": float(sizes.mean()), "pkt_len_std": float(sizes.std()), "pkt_len_max": float(sizes.max()),
            "pkt_len_min": float(sizes.min()), "iat_mean_ms": float(ia.mean()), "iat_std_ms": float(ia.std()),
            "iat_max_ms": float(ia.max()), "iat_min_ms": float(ia.min()),
            "bytes_per_s": float(sizes.sum() / (dur / 1000)), "pkts_per_s": float(len(sizes) / (dur / 1000)),
            "syn_cnt": f["flags"]["syn"], "ack_cnt": f["flags"]["ack"], "rst_cnt": f["flags"]["rst"],
            "fin_cnt": f["flags"]["fin"], "psh_cnt": f["flags"]["psh"],
            "down_up_ratio": float(sizes[~fwd].sum() / (sizes[fwd].sum() + 1)), "init_win_fwd": f["win"],
            "dst_port_wellknown": float(dport < 1024), "dst_port_norm": dport / 65535, "proto_tcp": float(proto == "tcp"),
            "proto_udp": float(proto == "udp"),
        }
        tls = f["tls"]
        if tls:
            feat.update({"is_encrypted": 1.0, "quic": float(bool(tls.get("quic"))),
                         "tls13": float(bool(tls.get("tls13") or tls.get("quic"))),
                         "cipher_suites_cnt": tls.get("cipher_suites_cnt", 0), "extensions_cnt": tls.get("extensions_cnt", 0),
                         "sni_entropy": _entropy(tls.get("sni", "")),
                         "ja3_rarity": 1.0 - ja3_counts.get(tls.get("ja3"), 0) / max(1, sum(ja3_counts.values())),
                         "beacon_score": float(np.clip(1 - cv, 0, 1))})
        k = min(SEQ_LEN, len(sizes))
        seq = np.zeros((SEQ_LEN, SEQ_CHANNELS))
        seq[:k, 0] = sizes[:k] * dirs[:k] / 1500
        seq[:k, 1] = np.log1p(iats[:k]) / 10
        out.append({"flow_id": f"pcap-{len(out)}", "src_ip": src, "dst_ip": dst, "dst_port": int(dport),
                    "ts": f["first"], "features": feat, "packet_sizes": (sizes[:k] * dirs[:k]).tolist(),
                    "packet_iats_ms": iats[:k].tolist()})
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
