"""Loaders for public benchmark datasets.

Supported:

* CIC-IDS2017 "MachineLearningCVE" CSVs (CICFlowMeter, leading-space column names)
  https://www.unb.ca/cic/datasets/ids-2017.html
* CSE-CIC-IDS2018 "TrafficForML_CICFlowMeter" CSVs (different, no-space column names)
  https://www.unb.ca/cic/datasets/ids-2018.html
* UNSW-NB15 training/testing CSVs  https://research.unsw.edu.au/projects/unsw-nb15-dataset

These datasets are flow-statistics only: no packet sequences and no TLS handshake metadata,
so the sequence tensor is filled with zeros and TLS columns with 0. Train the tabular-capable
members on them (``--members cnn,lstm,transformer,gnn,ae`` still works because the sequence
models also consume the tabular vector; the packet-sequence branch simply sees zeros).

Both CIC feature-name conventions are handled: 2017 uses "Total Fwd Packets" with a leading
space in most exports, 2018 uses "Tot Fwd Pkts". A single normalised lookup covers both.
"""
from __future__ import annotations

import glob
import os

import numpy as np
import pandas as pd

from .schema import SEQ_CHANNELS, SEQ_LEN

# Canonical-name -> (cognisecure feature, scale). Canonical names are lower-cased with spaces,
# underscores and slashes stripped, so "Total Fwd Packets", " Total Fwd Packets" and
# "Tot Fwd Pkts" all collapse to the same key family via CIC_ALIASES below.
CIC_MAP = {
    "flowduration": ("duration_ms", 1e-3),  # microseconds -> ms
    "totfwdpkts": ("fwd_pkts", 1),
    "totbwdpkts": ("bwd_pkts", 1),
    "totlenfwdpkts": ("fwd_bytes", 1),
    "totlenbwdpkts": ("bwd_bytes", 1),
    "pktlenmean": ("pkt_len_mean", 1),
    "pktlenstd": ("pkt_len_std", 1),
    "pktlenmax": ("pkt_len_max", 1),
    "pktlenmin": ("pkt_len_min", 1),
    "flowiatmean": ("iat_mean_ms", 1e-3),
    "flowiatstd": ("iat_std_ms", 1e-3),
    "flowiatmax": ("iat_max_ms", 1e-3),
    "flowiatmin": ("iat_min_ms", 1e-3),
    "flowbytss": ("bytes_per_s", 1),
    "flowpktss": ("pkts_per_s", 1),
    "synflagcnt": ("syn_cnt", 1),
    "ackflagcnt": ("ack_cnt", 1),
    "rstflagcnt": ("rst_cnt", 1),
    "finflagcnt": ("fin_cnt", 1),
    "pshflagcnt": ("psh_cnt", 1),
    "downupratio": ("down_up_ratio", 1),
    "initfwdwinbyts": ("init_win_fwd", 1),
}

# Column-name variants (2017 long form / 2018 short form) mapped to the canonical key.
CIC_ALIASES = {
    "flowduration": "flowduration",
    "totalfwdpackets": "totfwdpkts", "totfwdpkts": "totfwdpkts",
    "totalbackwardpackets": "totbwdpkts", "totbwdpkts": "totbwdpkts",
    "totallengthoffwdpackets": "totlenfwdpkts", "totlenfwdpkts": "totlenfwdpkts",
    "totallengthofbwdpackets": "totlenbwdpkts", "totlenbwdpkts": "totlenbwdpkts",
    "packetlengthmean": "pktlenmean", "pktlenmean": "pktlenmean",
    "packetlengthstd": "pktlenstd", "pktlenstd": "pktlenstd",
    "maxpacketlength": "pktlenmax", "pktlenmax": "pktlenmax",
    "minpacketlength": "pktlenmin", "pktlenmin": "pktlenmin",
    "flowiatmean": "flowiatmean", "flowiatstd": "flowiatstd", "flowiatmax": "flowiatmax", "flowiatmin": "flowiatmin",
    "flowbytss": "flowbytss", "flowbytess": "flowbytss", "flowpktss": "flowpktss", "flowpacketss": "flowpktss",
    "synflagcount": "synflagcnt", "synflagcnt": "synflagcnt",
    "ackflagcount": "ackflagcnt", "ackflagcnt": "ackflagcnt",
    "rstflagcount": "rstflagcnt", "rstflagcnt": "rstflagcnt",
    "finflagcount": "finflagcnt", "finflagcnt": "finflagcnt",
    "pshflagcount": "pshflagcnt", "pshflagcnt": "pshflagcnt",
    "downupratio": "downupratio",
    "initwinbytesforward": "initfwdwinbyts", "initfwdwinbyts": "initfwdwinbyts",
}

CIC_LABELS = {
    "benign": "BENIGN",
    "dos hulk": "DOS", "dos goldeneye": "DOS", "dos slowloris": "DOS", "dos slowhttptest": "DOS",
    "dos attacks-hulk": "DOS", "dos attacks-goldeneye": "DOS", "dos attacks-slowloris": "DOS",
    "dos attacks-slowhttptest": "DOS",
    "ddos": "DDOS", "ddos attack-hoic": "DDOS", "ddos attack-loic-udp": "DDOS", "ddos attacks-loic-http": "DDOS",
    "portscan": "PORTSCAN",
    "ftp-patator": "BRUTEFORCE", "ssh-patator": "BRUTEFORCE", "ftp-bruteforce": "BRUTEFORCE",
    "ssh-bruteforce": "BRUTEFORCE", "brute force -web": "WEB_ATTACK", "brute force -xss": "WEB_ATTACK",
    "bot": "BOTNET_C2",
    "infiltration": "EXFILTRATION", "infilteration": "EXFILTRATION", "heartbleed": "EXFILTRATION",
    "sql injection": "WEB_ATTACK",
}


class UnknownLabel(ValueError):
    """A dataset label has no mapping. Guessing would train attacks as normal traffic."""


def _canon(col: str) -> str:
    c = col.strip().lower()
    for ch in (" ", "_", "/", ".", "-"):
        c = c.replace(ch, "")
    return c


def _norm_label(v) -> str:
    s = str(v).strip().lower()
    # normalise the mojibake / em-dash variants of the CIC web-attack labels
    for junk in ("\x96", "�", "ï¿½", "–", "—"):
        s = s.replace(junk, "-")
    s = " ".join(s.split())
    if s in CIC_LABELS:
        return CIC_LABELS[s]
    if s.startswith("web attack"):
        return "WEB_ATTACK"
    raise UnknownLabel(f"unrecognised label {str(v)[:80]!r}: add it to CIC_LABELS; it is never assumed benign")


def load_cicids(path: str, limit: int | None = None, seed: int = 0, per_class_cap: int | None = None
                ) -> tuple[pd.DataFrame, np.ndarray]:
    """Load CIC-IDS2017 or CIC-IDS2018 CSV(s). ``path`` is a file or a directory of CSVs."""
    files = sorted(glob.glob(os.path.join(path, "*.csv"))) if os.path.isdir(path) else [path]
    frames = []
    for f in files:
        d = pd.read_csv(f, low_memory=False, encoding="latin-1")
        d.columns = [c.strip() for c in d.columns]
        canon = {_canon(c): c for c in d.columns}
        out = pd.DataFrame(index=d.index)
        for alias, key in CIC_ALIASES.items():
            if alias in canon:
                dst, scale = CIC_MAP[key]
                if dst not in out.columns:  # first matching alias wins
                    out[dst] = pd.to_numeric(d[canon[alias]], errors="coerce").fillna(0.0) * scale
        port_col = canon.get("dstport") or canon.get("destinationport")
        port = pd.to_numeric(d[port_col], errors="coerce").fillna(0).astype(int) if port_col else pd.Series(0, index=d.index)
        proto_col = canon.get("protocol")
        proto = pd.to_numeric(d[proto_col], errors="coerce").fillna(6) if proto_col else pd.Series(6, index=d.index)
        out["dst_port"] = port
        out["dst_port_wellknown"] = (port < 1024).astype(float)
        out["dst_port_norm"] = port / 65535.0
        out["proto_tcp"] = (proto == 6).astype(float)
        out["proto_udp"] = (proto == 17).astype(float)
        out["is_encrypted"] = ((port == 443) | (port == 8443)).astype(float)
        label_col = canon.get("label") or "Label"
        out["label"] = d[label_col].map(_norm_label)
        src_col = canon.get("sourceip") or canon.get("srcip")
        dst_col = canon.get("destinationip") or canon.get("dstip")
        out["src_ip"] = d[src_col].astype(str) if src_col else "0.0.0.0"
        out["dst_ip"] = d[dst_col].astype(str) if dst_col else "0.0.0.0"
        frames.append(out)
    raw = pd.concat(frames, ignore_index=True)
    raw = raw.replace([np.inf, -np.inf], 0).fillna(0.0)
    raw["user"], raw["device"], raw["ts"] = "-", raw["src_ip"], 0.0
    if per_class_cap:
        parts = [g.sample(min(len(g), per_class_cap), random_state=seed) for _, g in raw.groupby("label")]
        raw = pd.concat(parts, ignore_index=True).sample(frac=1, random_state=seed).reset_index(drop=True)
    if limit and len(raw) > limit:
        raw = raw.sample(limit, random_state=seed).reset_index(drop=True)
    raw["flow_id"] = [f"c{i:09d}" for i in range(len(raw))]
    return raw.reset_index(drop=True), np.zeros((len(raw), SEQ_LEN, SEQ_CHANNELS), dtype=np.float32)


UNSW_LABELS = {
    "normal": "BENIGN", "dos": "DOS", "reconnaissance": "PORTSCAN", "analysis": "PORTSCAN",
    "exploits": "WEB_ATTACK", "fuzzers": "WEB_ATTACK", "backdoor": "BOTNET_C2", "backdoors": "BOTNET_C2",
    "worms": "MALWARE_DELIVERY", "shellcode": "MALWARE_DELIVERY", "generic": "DOS",
}


def _unsw_label(v: str) -> str:
    if v not in UNSW_LABELS:
        raise UnknownLabel(f"unrecognised UNSW attack_cat {v[:80]!r}; it is never assumed benign")
    return UNSW_LABELS[v]


def load_unsw(path: str, limit: int | None = None, seed: int = 0) -> tuple[pd.DataFrame, np.ndarray]:
    raw = pd.read_csv(path, low_memory=False)
    raw.columns = [c.strip().lstrip("﻿") for c in raw.columns]
    out = pd.DataFrame()
    out["duration_ms"] = pd.to_numeric(raw["dur"], errors="coerce").fillna(0) * 1000
    out["fwd_pkts"], out["bwd_pkts"] = raw["spkts"], raw["dpkts"]
    out["fwd_bytes"], out["bwd_bytes"] = raw["sbytes"], raw["dbytes"]
    out["pkt_len_mean"] = (raw["sbytes"] + raw["dbytes"]) / (raw["spkts"] + raw["dpkts"]).clip(lower=1)
    out["pkt_len_max"] = raw.get("smean", 0)
    out["iat_mean_ms"] = raw.get("sinpkt", 0)
    out["iat_std_ms"] = raw.get("sjit", 0)
    out["bytes_per_s"] = (raw["sbytes"] + raw["dbytes"]) / pd.to_numeric(raw["dur"], errors="coerce").clip(lower=1e-3)
    out["pkts_per_s"] = raw.get("rate", 0)
    out["syn_cnt"] = (raw.get("synack", 0) > 0).astype(float)
    out["down_up_ratio"] = raw["dbytes"] / (raw["sbytes"] + 1)
    out["init_win_fwd"] = raw.get("swin", 0)
    proto = raw["proto"].astype(str).str.lower()
    out["proto_tcp"] = (proto == "tcp").astype(float)
    out["proto_udp"] = (proto == "udp").astype(float)
    svc = raw.get("service", pd.Series("-", index=raw.index)).astype(str).str.lower()
    out["is_encrypted"] = svc.isin(["ssl", "https"]).astype(float)
    out["dst_port_wellknown"] = 0.0
    out["dst_port_norm"] = 0.0
    cat = raw["attack_cat"].fillna("").astype(str).str.strip().str.lower().replace("", "normal")
    flag = raw.get("label", raw.get("Label"))
    if flag is None:
        raise UnknownLabel("the UNSW file has no label column, so its attack categories cannot be checked")
    if ((pd.to_numeric(flag, errors="raise") != 0) != (cat != "normal")).any():
        raise UnknownLabel("the UNSW label and attack_cat columns disagree; refusing to guess")
    out["label"] = cat.map(_unsw_label)
    out["src_ip"], out["dst_ip"], out["user"], out["device"], out["ts"], out["dst_port"] = "-", "-", "-", "-", 0.0, 0
    out = out.replace([np.inf, -np.inf], 0).fillna(0.0)
    if limit and len(out) > limit:
        out = out.sample(limit, random_state=seed).reset_index(drop=True)
    out["flow_id"] = [f"u{i:09d}" for i in range(len(out))]
    return out.reset_index(drop=True), np.zeros((len(out), SEQ_LEN, SEQ_CHANNELS), dtype=np.float32)
