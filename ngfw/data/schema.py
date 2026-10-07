"""Canonical feature schema shared by every component of CogniSecure.

A *flow* is a bidirectional 5-tuple conversation. Each flow carries three views:

1. ``TABULAR_FEATURES``  - flow-level statistics (CICFlowMeter style) + encrypted
   session metadata (TLS 1.3 / QUIC handshake fields). No payload is ever used.
2. ``SEQ_LEN`` x ``SEQ_CHANNELS`` packet sequence - signed packet sizes and
   inter-arrival times of the first N packets. Feeds CNN / LSTM / Transformer.
3. Identity/context - src/dst IP, user, device, timestamp. Feeds the graph model
   (GNN), UEBA risk scoring and the Zero Trust policy engine.
"""
from __future__ import annotations

ATTACK_CLASSES: list[str] = [
    "BENIGN",
    "DOS",
    "DDOS",
    "PORTSCAN",
    "BRUTEFORCE",
    "WEB_ATTACK",
    "BOTNET_C2",
    "EXFILTRATION",
    "MALWARE_DELIVERY",
    "DNS_TUNNEL",        # covert exfil / C2 over DNS (port 53) — high query volume, long-lived
    "LATERAL_MOVEMENT",  # east-west spread over admin protocols (SMB/RDP/WinRM/SSH), internal->internal
]
CLASS_TO_ID = {c: i for i, c in enumerate(ATTACK_CLASSES)}

# Classes the encrypted-traffic sub-model distinguishes (metadata only, no decryption).
ENCRYPTED_CLASSES: list[str] = ["BENIGN", "C2", "EXFILTRATION", "MALWARE"]
ENC_MAP = {
    "BENIGN": "BENIGN",
    "BOTNET_C2": "C2",
    "EXFILTRATION": "EXFILTRATION",
    "MALWARE_DELIVERY": "MALWARE",
}

FLOW_FEATURES: list[str] = [
    "duration_ms",
    "fwd_pkts",
    "bwd_pkts",
    "fwd_bytes",
    "bwd_bytes",
    "pkt_len_mean",
    "pkt_len_std",
    "pkt_len_max",
    "pkt_len_min",
    "iat_mean_ms",
    "iat_std_ms",
    "iat_max_ms",
    "iat_min_ms",
    "bytes_per_s",
    "pkts_per_s",
    "syn_cnt",
    "ack_cnt",
    "rst_cnt",
    "fin_cnt",
    "psh_cnt",
    "down_up_ratio",
    "init_win_fwd",
    "dst_port_wellknown",  # 1 if dst port < 1024
    "dst_port_norm",  # dst_port / 65535
    "proto_tcp",
    "proto_udp",
]

TLS_FEATURES: list[str] = [
    "is_encrypted",
    "tls13",
    "quic",
    "cipher_suites_cnt",
    "extensions_cnt",
    "sni_entropy",
    "cert_validity_days",
    "cert_self_signed",
    "ja3_rarity",  # 0 = very common fingerprint, 1 = never seen
    "handshake_ms",
    "beacon_score",  # periodicity of the conversation (1 = perfectly periodic)
]

TABULAR_FEATURES: list[str] = FLOW_FEATURES + TLS_FEATURES

SEQ_LEN = 32
SEQ_CHANNELS = 2  # (signed packet size / 1500, log1p(iat_ms) / 10)

CONTEXT_FIELDS: list[str] = ["flow_id", "ts", "src_ip", "dst_ip", "dst_port", "user", "device", "label"]

# Features that must be log-scaled before standardisation (heavy tailed).
LOG_FEATURES = {
    "duration_ms", "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes", "pkt_len_std",
    "iat_mean_ms", "iat_std_ms", "iat_max_ms", "iat_min_ms", "bytes_per_s", "pkts_per_s",
    "syn_cnt", "ack_cnt", "rst_cnt", "fin_cnt", "psh_cnt", "down_up_ratio",
    "cert_validity_days", "handshake_ms", "cipher_suites_cnt", "extensions_cnt", "init_win_fwd",
}
