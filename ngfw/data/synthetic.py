"""Realistic synthetic enterprise traffic generator.

Why synthetic?  Public datasets (CIC-IDS2017/2018, UNSW-NB15, CIC-IoT2023) do not ship
packet-level sequences *and* TLS 1.3 / QUIC handshake metadata *and* user identity in one
place. The generator produces all three views so every module (sequence models, GNN,
encrypted-traffic classifier, UEBA, Zero Trust) can be developed and demoed end-to-end.
Benchmark numbers for the report should come from the real datasets via ``loaders.py``.

Every flow is generated at *packet level* and the flow statistics are then computed from
those packets, so the tabular and sequence views are always consistent with each other.
Class distributions deliberately overlap (hard negatives such as periodic NTP/update
checks or large benign downloads) so the task is not trivially separable.
"""
from __future__ import annotations

import math
import string
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from .schema import ATTACK_CLASSES, FLOW_FEATURES, SEQ_CHANNELS, SEQ_LEN, TLS_FEATURES

# --------------------------------------------------------------------------------------
# Network topology
# --------------------------------------------------------------------------------------

SEGMENTS: dict[str, str] = {
    "corp": "10.10.1.",
    "dev": "10.10.2.",
    "finance": "10.10.3.",
    "servers": "10.20.0.",
    "db": "10.30.0.",
    "iot": "10.40.0.",
}


@dataclass
class Topology:
    rng: np.random.Generator
    hosts: dict[str, list[str]] = field(default_factory=dict)
    users: dict[str, dict] = field(default_factory=dict)
    external: list[str] = field(default_factory=list)
    botnet_pool: list[str] = field(default_factory=list)

    @classmethod
    def build(cls, rng: np.random.Generator, n_users: int = 40) -> "Topology":
        t = cls(rng=rng)
        sizes = {"corp": 30, "dev": 15, "finance": 10, "servers": 8, "db": 4, "iot": 12}
        for seg, prefix in SEGMENTS.items():
            t.hosts[seg] = [f"{prefix}{i}" for i in range(10, 10 + sizes[seg])]
        roles = ["employee"] * 6 + ["developer"] * 3 + ["finance"] * 2 + ["admin"]
        first = ["aarav", "diya", "kabir", "isha", "rohan", "meera", "arjun", "sara", "vivaan", "anika",
                 "reyansh", "tara", "ayaan", "nisha", "dev", "kiara", "ishaan", "riya", "vihaan", "zoya"]
        for i in range(n_users):
            role = roles[i % len(roles)]
            seg = {"employee": "corp", "developer": "dev", "finance": "finance", "admin": "corp"}[role]
            name = f"{first[i % len(first)]}.{i:02d}"
            t.users[name] = {"role": role, "segment": seg, "device": t.hosts[seg][i % len(t.hosts[seg])],
                             "work_start": int(rng.integers(8, 11)), "work_end": int(rng.integers(17, 20))}
        t.external = [f"{rng.integers(11, 223)}.{rng.integers(0, 255)}.{rng.integers(0, 255)}.{rng.integers(1, 254)}"
                      for _ in range(300)]
        t.botnet_pool = [f"{rng.integers(11, 223)}.{rng.integers(0, 255)}.{rng.integers(0, 255)}.{rng.integers(1, 254)}"
                         for _ in range(400)]
        return t

    def internal_hosts(self) -> list[str]:
        return [h for seg in self.hosts.values() for h in seg]

    def segment_of(self, ip: str) -> str:
        for seg, prefix in SEGMENTS.items():
            if ip.startswith(prefix):
                return seg
        return "internet"


# --------------------------------------------------------------------------------------
# Packet-level flow synthesis
# --------------------------------------------------------------------------------------

@dataclass
class Packets:
    sizes: np.ndarray  # bytes, >0
    dirs: np.ndarray  # +1 fwd (client->server), -1 bwd
    iats: np.ndarray  # ms, first = 0
    flags: dict  # syn/ack/rst/fin/psh counts


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    # sorted() so the summation order (and thus the float result) is identical across processes,
    # regardless of PYTHONHASHSEED — needed for a byte-reproducible dataset release.
    p = np.array([s.count(c) for c in sorted(set(s))], dtype=float) / len(s)
    return float(-(p * np.log2(p)).sum())


class FlowFactory:
    """Creates one flow (dict of features + sequence) for a given class."""

    def __init__(self, rng: np.random.Generator):
        self.rng = rng

    # ---- helpers ---------------------------------------------------------------------
    def _lognorm(self, median: float, sigma: float) -> float:
        return float(median * math.exp(self.rng.normal(0, sigma)))

    def _pkts(self, n: int, fwd_size: tuple, bwd_size: tuple, fwd_ratio: float,
              iat_median: float, iat_sigma: float, periodic: float = 0.0) -> Packets:
        r = self.rng
        n = max(1, int(n))
        dirs = np.where(r.random(n) < fwd_ratio, 1, -1)
        dirs[0] = 1
        fs = np.clip(r.normal(fwd_size[0], fwd_size[1], n), 40, 1500)
        bs = np.clip(r.normal(bwd_size[0], bwd_size[1], n), 40, 1500)
        sizes = np.where(dirs > 0, fs, bs).round()
        if periodic > 0:  # beaconing: low coefficient of variation
            iats = np.abs(r.normal(iat_median, iat_median * (1 - periodic) * 0.8 + 1e-3, n))
        else:
            iats = iat_median * np.exp(r.normal(0, iat_sigma, n))
        iats[0] = 0.0
        return Packets(sizes=sizes, dirs=dirs, iats=iats, flags={})

    def _tls(self, *, encrypted: bool, tls13: float = 0.8, quic: float = 0.0, rare_ja3: float = 0.05,
             self_signed: float = 0.01, dga: bool = False, cert_days: float = 365) -> dict:
        r = self.rng
        if not encrypted:
            return {k: 0.0 for k in TLS_FEATURES}
        if dga:
            sni = "".join(r.choice(list(string.ascii_lowercase + string.digits), int(r.integers(12, 24))))
        else:
            sni = str(r.choice(["www.google.com", "outlook.office365.com", "github.com", "slack.com",
                                "cdn.jsdelivr.net", "api.razorpay.com", "zoom.us", "drive.google.com",
                                "update.microsoft.com", "s3.amazonaws.com", "ntp.ubuntu.com"]))
        is_quic = float(r.random() < quic)
        return {
            "is_encrypted": 1.0,
            "tls13": float(is_quic or r.random() < tls13),
            "quic": is_quic,
            "cipher_suites_cnt": float(r.integers(3, 8) if r.random() < rare_ja3 else r.integers(12, 19)),
            "extensions_cnt": float(r.integers(4, 9) if r.random() < rare_ja3 else r.integers(11, 18)),
            "sni_entropy": _entropy(sni) + r.normal(0, 0.1),
            "cert_validity_days": max(1.0, self._lognorm(cert_days, 0.35)),
            "cert_self_signed": float(r.random() < self_signed),
            "ja3_rarity": float(np.clip(r.beta(5, 2) if r.random() < rare_ja3 else r.beta(1.2, 12), 0, 1)),
            "handshake_ms": self._lognorm(35 if not is_quic else 18, 0.5),
            "beacon_score": 0.0,  # filled from the packet timing
        }

    # ---- class profiles --------------------------------------------------------------
    def make(self, cls: str) -> tuple[Packets, dict, int, str]:
        """Returns (packets, tls_meta, dst_port, protocol)."""
        r = self.rng
        if cls == "BENIGN":
            kind = r.choice(["web", "web", "web", "quic", "dns", "ssh", "smb", "download", "ntp", "api", "update"])
            if kind == "web":
                p = self._pkts(self._lognorm(40, 0.8), (380, 150), (1100, 350), 0.4, 25, 1.2)
                return p, self._tls(encrypted=True), 443, "tcp"
            if kind == "quic":
                p = self._pkts(self._lognorm(120, 0.8), (150, 60), (1250, 150), 0.25, 8, 1.0)
                return p, self._tls(encrypted=True, quic=1.0), 443, "udp"
            if kind == "dns":
                p = self._pkts(2, (70, 10), (160, 60), 0.5, 15, 0.5)
                return p, self._tls(encrypted=False), 53, "udp"
            if kind == "ssh":
                p = self._pkts(self._lognorm(300, 0.7), (100, 40), (120, 60), 0.55, 150, 1.4)
                return p, self._tls(encrypted=False), 22, "tcp"
            if kind == "smb":
                p = self._pkts(self._lognorm(200, 0.9), (400, 300), (1200, 300), 0.35, 5, 1.0)
                return p, self._tls(encrypted=False), 445, "tcp"
            if kind == "download":  # hard negative for MALWARE_DELIVERY
                p = self._pkts(self._lognorm(900, 0.6), (90, 20), (1400, 80), 0.1, 3, 0.9)
                return p, self._tls(encrypted=True, rare_ja3=0.1), 443, "tcp"
            if kind == "ntp":  # hard negative for C2 beaconing (periodic)
                p = self._pkts(self._lognorm(12, 0.4), (90, 5), (90, 5), 0.5, 1000, 0.1, periodic=0.9)
                return p, self._tls(encrypted=False), 123, "udp"
            if kind == "update":  # periodic + TLS -> hardest negative for C2
                p = self._pkts(self._lognorm(20, 0.5), (300, 80), (900, 300), 0.45, 2000, 0.3, periodic=0.6)
                return p, self._tls(encrypted=True, rare_ja3=0.15, cert_days=300), 443, "tcp"
            p = self._pkts(self._lognorm(14, 0.6), (450, 150), (700, 300), 0.5, 40, 1.0)  # api
            return p, self._tls(encrypted=True), int(r.choice([443, 8443])), "tcp"

        if cls == "DOS":
            if r.random() < 0.5:  # slowloris / slow http
                p = self._pkts(self._lognorm(30, 0.5), (60, 10), (60, 5), 0.9, 8000, 0.4)
            else:  # hulk style http flood
                p = self._pkts(self._lognorm(8, 0.4), (420, 60), (200, 150), 0.7, 3, 0.6)
            return p, self._tls(encrypted=False), 80, "tcp"

        if cls == "DDOS":
            if r.random() < 0.5:  # SYN flood fragment
                p = self._pkts(self._lognorm(3, 0.4), (60, 2), (60, 2), 0.95, 0.4, 0.8)
                return p, self._tls(encrypted=False), 80, "tcp"
            p = self._pkts(self._lognorm(60, 0.6), (900, 300), (60, 5), 0.99, 0.2, 0.7)  # UDP amplification
            return p, self._tls(encrypted=False), int(r.choice([53, 123, 1900, 11211])), "udp"

        if cls == "PORTSCAN":
            p = self._pkts(int(r.choice([1, 2, 2, 3])), (60, 2), (54, 2), 0.6, 0.5, 0.8)
            return p, self._tls(encrypted=False), int(r.integers(1, 65535)), "tcp"

        if cls == "BRUTEFORCE":
            p = self._pkts(self._lognorm(22, 0.25), (110, 25), (100, 30), 0.52, 30, 0.6)
            return p, self._tls(encrypted=False), int(r.choice([22, 22, 3389, 21, 445])), "tcp"

        if cls == "WEB_ATTACK":  # SQLi / XSS / path traversal: larger requests, error responses
            p = self._pkts(self._lognorm(12, 0.5), (700, 250), (450, 200), 0.55, 20, 1.0)
            enc = r.random() < 0.4
            return p, self._tls(encrypted=enc, rare_ja3=0.4), 443 if enc else 80, "tcp"

        if cls == "BOTNET_C2":  # periodic beacons, rare JA3, DGA domains, self-signed certs
            p = self._pkts(self._lognorm(14, 0.4), (220, 60), (180, 60), 0.5, 5000, 0.2,
                           periodic=float(r.uniform(0.6, 0.97)))
            return p, self._tls(encrypted=True, rare_ja3=0.75, self_signed=0.5, dga=r.random() < 0.7,
                                cert_days=45), int(r.choice([443, 443, 8443, 4444])), "tcp"

        if cls == "EXFILTRATION":  # bulk outbound over TLS to attacker infrastructure
            p = self._pkts(self._lognorm(900, 0.6), (1350, 120), (80, 20), 0.88, 6, 0.9)
            return p, self._tls(encrypted=True, rare_ja3=0.5, self_signed=0.2, dga=r.random() < 0.3,
                                cert_days=90), 443, "tcp"

        if cls == "MALWARE_DELIVERY":  # payload download from fresh infra
            p = self._pkts(self._lognorm(700, 0.6), (95, 25), (1380, 100), 0.12, 4, 1.0)
            return p, self._tls(encrypted=True, rare_ja3=0.55, self_signed=0.35, dga=r.random() < 0.5,
                                cert_days=30), int(r.choice([443, 443, 8080])), "tcp"

        if cls == "DNS_TUNNEL":  # covert channel over DNS: many small queries, oversized answers, sustained
            p = self._pkts(self._lognorm(220, 0.5), (95, 25), (240, 95), 0.5, 35, 0.5,
                           periodic=float(r.uniform(0.3, 0.7)))
            return p, self._tls(encrypted=False), 53, ("tcp" if r.random() < 0.15 else "udp")

        if cls == "LATERAL_MOVEMENT":  # east-west over admin protocols after a foothold
            port = int(r.choice([445, 445, 3389, 5985, 22, 135]))
            p = self._pkts(self._lognorm(60, 0.7), (320, 160), (520, 260), 0.45, 20, 1.1)
            return p, self._tls(encrypted=False), port, "tcp"
        raise ValueError(cls)


def flow_statistics(p: Packets, proto: str, dst_port: int, cls: str, rng: np.random.Generator) -> dict:
    """CICFlowMeter-style statistics computed from the packet list."""
    fwd = p.dirs > 0
    n = len(p.sizes)
    dur = float(p.iats.sum()) + 0.1
    iat = p.iats[1:] if n > 1 else np.array([0.0])
    fwd_pkts, bwd_pkts = int(fwd.sum()), int((~fwd).sum())
    fb, bb = float(p.sizes[fwd].sum()), float(p.sizes[~fwd].sum())
    if proto == "tcp":
        if cls in ("PORTSCAN",):
            syn, ack, rst, fin = 1, int(n > 1), int(rng.random() < 0.8), 0
        elif cls == "DDOS" and n <= 6:
            syn, ack, rst, fin = n, 0, 0, 0
        else:
            syn, ack, rst, fin = 1, max(0, n - 1), int(rng.random() < 0.05), int(rng.random() < 0.9)
        psh = int(fwd_pkts * (0.8 if cls in ("WEB_ATTACK", "BRUTEFORCE") else 0.4))
    else:
        syn = ack = rst = fin = psh = 0
    cv = float(iat.std() / (iat.mean() + 1e-6)) if n > 2 else 1.0
    feats = {
        "duration_ms": dur,
        "fwd_pkts": fwd_pkts,
        "bwd_pkts": bwd_pkts,
        "fwd_bytes": fb,
        "bwd_bytes": bb,
        "pkt_len_mean": float(p.sizes.mean()),
        "pkt_len_std": float(p.sizes.std()),
        "pkt_len_max": float(p.sizes.max()),
        "pkt_len_min": float(p.sizes.min()),
        "iat_mean_ms": float(iat.mean()),
        "iat_std_ms": float(iat.std()),
        "iat_max_ms": float(iat.max()),
        "iat_min_ms": float(iat.min()),
        "bytes_per_s": (fb + bb) / (dur / 1000.0),
        "pkts_per_s": n / (dur / 1000.0),
        "syn_cnt": syn,
        "ack_cnt": ack,
        "rst_cnt": rst,
        "fin_cnt": fin,
        "psh_cnt": psh,
        "down_up_ratio": bb / (fb + 1.0),
        "init_win_fwd": float(rng.choice([1024, 8192, 29200, 64240, 65535])) if proto == "tcp" else 0.0,
        "dst_port_wellknown": float(dst_port < 1024),
        "dst_port_norm": dst_port / 65535.0,
        "proto_tcp": float(proto == "tcp"),
        "proto_udp": float(proto == "udp"),
    }
    feats["_beacon"] = float(np.clip(1.0 - cv, 0.0, 1.0)) if n > 3 else 0.0
    return feats


def packet_sequence(p: Packets) -> np.ndarray:
    seq = np.zeros((SEQ_LEN, SEQ_CHANNELS), dtype=np.float32)
    k = min(SEQ_LEN, len(p.sizes))
    seq[:k, 0] = (p.sizes[:k] * p.dirs[:k]) / 1500.0
    seq[:k, 1] = np.log1p(p.iats[:k]) / 10.0
    return seq


# --------------------------------------------------------------------------------------
# Scenario-level generation (who talks to whom)
# --------------------------------------------------------------------------------------

DEFAULT_MIX = {
    "BENIGN": 0.58, "DOS": 0.05, "DDOS": 0.05, "PORTSCAN": 0.05, "BRUTEFORCE": 0.04,
    "WEB_ATTACK": 0.04, "BOTNET_C2": 0.05, "EXFILTRATION": 0.04, "MALWARE_DELIVERY": 0.04,
    "DNS_TUNNEL": 0.055, "LATERAL_MOVEMENT": 0.055,
}


class TrafficGenerator:
    def __init__(self, seed: int = 7, n_users: int = 40):
        self.rng = np.random.default_rng(seed)
        self.topo = Topology.build(self.rng, n_users=n_users)
        self.factory = FlowFactory(self.rng)
        self._counter = 0
        # persistent "campaign" actors make the graph structure meaningful for the GNN
        self.scanner = self.rng.choice(self.topo.external)
        self.brute_src = self.rng.choice(self.topo.external)
        self.infected = list(self.rng.choice(self.topo.hosts["corp"] + self.topo.hosts["iot"], 4, replace=False))
        self.c2_servers = list(self.rng.choice(self.topo.botnet_pool, 3, replace=False))
        self.insider = self.rng.choice(list(self.topo.users))

    def _endpoints(self, cls: str) -> tuple[str, str, str]:
        r, t = self.rng, self.topo
        users = list(t.users)
        if cls == "BENIGN":
            u = r.choice(users)
            src = t.users[u]["device"]
            dst = r.choice(t.external) if r.random() < 0.7 else r.choice(t.hosts["servers"] + t.hosts["db"])
            return src, dst, u
        if cls in ("DOS",):
            return r.choice(t.external[:20]), r.choice(t.hosts["servers"][:3]), "-"
        if cls == "DDOS":
            return r.choice(t.botnet_pool), t.hosts["servers"][0], "-"
        if cls == "PORTSCAN":
            src = self.scanner if r.random() < 0.8 else r.choice(t.external)
            return src, r.choice(t.hosts["servers"] + t.hosts["db"] + t.hosts["corp"]), "-"
        if cls == "BRUTEFORCE":
            return self.brute_src, r.choice(t.hosts["servers"]), "-"
        if cls == "WEB_ATTACK":
            return r.choice(t.external[20:60]), r.choice(t.hosts["servers"][:3]), "-"
        if cls == "BOTNET_C2":
            src = r.choice(self.infected)
            u = next((k for k, v in t.users.items() if v["device"] == src), "-")
            return src, r.choice(self.c2_servers), u
        if cls == "EXFILTRATION":
            u = self.insider if r.random() < 0.6 else r.choice(users)
            return t.users[u]["device"], r.choice(t.botnet_pool[:40]), u
        if cls == "MALWARE_DELIVERY":
            u = r.choice(users)
            return r.choice(t.botnet_pool[40:120]), t.users[u]["device"], u
        if cls == "DNS_TUNNEL":  # internal host -> external tunnel endpoint (looks like a resolver)
            u = self.insider if r.random() < 0.5 else r.choice(users)
            return t.users[u]["device"], r.choice(t.external), u
        if cls == "LATERAL_MOVEMENT":  # compromised internal host reaching deeper, east-west
            src = r.choice(self.infected)
            u = next((k for k, v in t.users.items() if v["device"] == src), "-")
            dst = r.choice(t.hosts["servers"] + t.hosts["db"] + t.hosts["finance"])
            return src, dst, u
        raise ValueError(cls)

    def flow(self, cls: str, ts: float | None = None) -> tuple[dict, np.ndarray]:
        p, tls, port, proto = self.factory.make(cls)
        feats = flow_statistics(p, proto, port, cls, self.rng)
        beacon = feats.pop("_beacon")
        if tls["is_encrypted"]:
            tls["beacon_score"] = beacon
        feats.update(tls)
        src, dst, user = self._endpoints(cls)
        self._counter += 1
        if ts is None:
            # attacks skew to off-hours for insider/C2 activity
            off_hours = ("EXFILTRATION", "BOTNET_C2", "DNS_TUNNEL", "LATERAL_MOVEMENT")
            hour = self.rng.integers(0, 24) if cls in off_hours else self.rng.integers(8, 20)
            ts = 1_790_000_000 + int(self.rng.integers(0, 30)) * 86400 + int(hour) * 3600 + int(self.rng.integers(0, 3600))
        ctx = {
            "flow_id": f"f{self._counter:08d}",
            "ts": float(ts),
            "src_ip": src,
            "dst_ip": dst,
            "dst_port": int(port),
            "user": user,
            "device": src if src.startswith("10.") else dst,
            "label": cls,
        }
        feats.update(ctx)
        return feats, packet_sequence(p)

    def dataset(self, n: int, mix: dict[str, float] | None = None, label_noise: float = 0.005
                ) -> tuple[pd.DataFrame, np.ndarray]:
        mix = mix or DEFAULT_MIX
        classes = list(mix)
        probs = np.array([mix[c] for c in classes], dtype=float)
        probs /= probs.sum()
        labels = self.rng.choice(classes, size=n, p=probs)
        rows, seqs = [], np.zeros((n, SEQ_LEN, SEQ_CHANNELS), dtype=np.float32)
        for i, c in enumerate(labels):
            row, seq = self.flow(str(c))
            rows.append(row)
            seqs[i] = seq
        df = pd.DataFrame(rows)
        if label_noise > 0:  # real datasets have noisy labels too
            flip = self.rng.random(n) < label_noise
            df.loc[flip, "label"] = self.rng.choice(ATTACK_CLASSES, flip.sum())
        return df, seqs


def generate(n: int = 20000, seed: int = 7) -> tuple[pd.DataFrame, np.ndarray]:
    return TrafficGenerator(seed=seed).dataset(n)


__all__ = ["TrafficGenerator", "Topology", "generate", "FLOW_FEATURES", "TLS_FEATURES", "SEGMENTS"]
