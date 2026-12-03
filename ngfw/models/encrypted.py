"""Analysis of encrypted flows from their clear-text metadata only (no decryption).

Input: flow records from the flow tracker with ``encrypted`` metadata (:mod:`ngfw.dataplane.tls_meta`).
Four detectors, each simple enough to explain in one sentence:

* :class:`FingerprintBaseline` - a TLS client fingerprint (JA4-style) or QUIC header pattern that the
  network, or this client, has not used before.
* :class:`BeaconDetector` - one client connecting to the same server and port at regular intervals,
  as command-and-control "beacons" do.
* :class:`VolumeRule` - one client sending far more encrypted data to a server than it receives.
* :class:`EncryptedAnomalyModel` - an Isolation Forest fitted on **normal flows only**: sizes,
  timing and handshake fields that do not look like normal encrypted traffic.

:class:`EncryptedAnalyzer` runs all four on flows in order of their start time and says whether each
flow is ``benign`` or ``anomalous``, with an advisory category (C2, EXFILTRATION, UNKNOWN_CLIENT or
ANOMALOUS) taken from which detector fired.

This is separate from the shipped flow model (:mod:`ngfw.models.flow_engine`), which it does not
change, and it never blocks anything. Thresholds are fixed in docs/EXPERIMENTAL_METHODOLOGY.md.
"""
from __future__ import annotations

import math
from collections import Counter, OrderedDict, defaultdict, deque
from statistics import median

import numpy as np

# ---- constants fixed by the pre-registered plan (docs/EXPERIMENTAL_METHODOLOGY.md, "Encrypted traffic")
MIN_CLIENT_FLOWS = 20       # a client needs this many baseline flows before "new for this client" is used
BEACON_WINDOW_S = 600.0
BEACON_MIN_CONNECTIONS = 8  # 7 gaps
BEACON_MIN_GAP_S = 2.0
BEACON_MAX_GAP_S = 3600.0
BEACON_MAX_SPREAD = 0.25    # median absolute deviation of the gaps / their median
VOLUME_WINDOW_S = 300.0
VOLUME_MIN_UP = 5_000_000   # client payload bytes to one server in the window
VOLUME_MIN_RATIO = 3.0      # ... and at least this many times what the server sent back
ANOMALY_FPR = 0.001         # the anomaly threshold flags at most 0.1% of calibration flows
MAX_KEYS = 100_000
SEQ = 8                     # first packet sizes used by the anomaly model


def fingerprint(flow: dict) -> str | None:
    """JA4 of a complete ClientHello, or a QUIC header pattern. None when there is nothing to compare."""
    e = flow.get("encrypted") or {}
    if e.get("kind") == "tls":
        return e.get("ja4")
    if e.get("kind") == "quic" and "quic_version" in e:
        if e.get("gquic"):
            return f"gquic_{e['gquic']}"
        first = (e.get("initial_sizes") or [0])[0]
        return f"q{e['quic_version']:08x}_{e['dcid_len']}_{e['scid_len']}_{first // 50 * 50}"
    return None


class FingerprintBaseline:
    """Which fingerprints each client, and the whole network, used while learning. Frozen after fit()."""

    def __init__(self) -> None:
        self.network: Counter = Counter()
        self.clients: dict[str, Counter] = defaultdict(Counter)

    def fit(self, flows) -> "FingerprintBaseline":
        for f in flows:
            if (fp := fingerprint(f)) is not None:
                self.network[fp] += 1
                if f["src_ip"] in self.clients or len(self.clients) < MAX_KEYS:
                    self.clients[f["src_ip"]][fp] += 1
        return self

    def check(self, flow: dict, src: str | None = None) -> str | None:
        """``new_network``, ``new_client`` or None."""
        fp = fingerprint(flow)
        if fp is None:
            return None
        if fp not in self.network:
            return "new_network"
        seen = self.clients.get(src or flow["src_ip"])
        if seen is not None and sum(seen.values()) >= MIN_CLIENT_FLOWS and fp not in seen:
            return "new_client"
        return None


class BeaconDetector:
    """Regular connections from one client to one server and port. Feed flows in order of start time."""

    def __init__(self) -> None:
        self.starts: "OrderedDict[tuple, deque]" = OrderedDict()

    def observe(self, flow: dict, src: str | None = None) -> dict | None:
        kind = (flow.get("encrypted") or {}).get("kind")
        key = (src or flow["src_ip"], flow["dst_ip"], flow["dst_port"], kind)
        ts = float(flow["ts"])
        q = self.starts.get(key)
        if q is None:
            if len(self.starts) >= MAX_KEYS:
                self.starts.popitem(last=False)
            q = self.starts[key] = deque(maxlen=64)
        self.starts.move_to_end(key)
        while q and ts - q[0] > BEACON_WINDOW_S:
            q.popleft()
        q.append(ts)
        if len(q) < BEACON_MIN_CONNECTIONS:
            return None
        gaps = [b - a for a, b in zip(q, list(q)[1:])]
        mid = median(gaps)
        if not BEACON_MIN_GAP_S <= mid <= BEACON_MAX_GAP_S:
            return None
        spread = median(abs(g - mid) for g in gaps) / mid
        if spread > BEACON_MAX_SPREAD:
            return None
        return {"connections": len(q), "median_gap_s": round(mid, 3), "spread": round(spread, 3)}


class VolumeRule:
    """Much more encrypted data sent to one server than received from it, within a sliding window."""

    def __init__(self) -> None:
        self.recent: "OrderedDict[tuple, deque]" = OrderedDict()

    def observe(self, flow: dict, src: str | None = None) -> dict | None:
        key = (src or flow["src_ip"], flow["dst_ip"])
        ts = float(flow["ts"])
        feat = flow["features"]
        q = self.recent.get(key)
        if q is None:
            if len(self.recent) >= MAX_KEYS:
                self.recent.popitem(last=False)
            q = self.recent[key] = deque(maxlen=10_000)
        self.recent.move_to_end(key)
        while q and ts - q[0][0] > VOLUME_WINDOW_S:
            q.popleft()
        q.append((ts, float(feat.get("fwd_data_bytes", 0)), float(feat.get("bwd_data_bytes", 0))))
        up, down = sum(x[1] for x in q), sum(x[2] for x in q)
        if up >= VOLUME_MIN_UP and up >= VOLUME_MIN_RATIO * max(down, 1.0):
            return {"up_bytes": int(up), "down_bytes": int(down), "seconds": VOLUME_WINDOW_S}
        return None


# ------------------------------------------------------------------ anomaly model
FEATURES = (["log_up", "log_down", "up_share", "log_duration_ms", "log_fwd_pkts", "log_bwd_pkts", "log_up_per_pkt",
             "log_down_per_pkt", "log_iat_mean_ms", "log_iat_max_ms", "is_quic", "tls13", "cipher_count",
             "extension_count", "has_alpn", "has_sni", "sni_len", "session_id_len", "key_share_count",
             "log_handshake_ms", "hello_complete"] + [f"size_{i}" for i in range(SEQ)])


def vector(flow: dict) -> list[float]:
    """The anomaly model's inputs. Only sizes, times and clear-text handshake fields."""
    f, e = flow["features"], flow.get("encrypted") or {}
    up, down = float(f.get("fwd_data_bytes", 0)), float(f.get("bwd_data_bytes", 0))
    fp, bp = float(f.get("fwd_pkts", 0)), float(f.get("bwd_pkts", 0))
    sizes = [s / 1500.0 for s in flow.get("packet_sizes", [])[:SEQ]]
    sizes += [0.0] * (SEQ - len(sizes))
    hs = e.get("handshake_ms")
    return [math.log1p(up), math.log1p(down), up / (up + down + 1), math.log1p(float(f.get("duration_ms", 0))),
            math.log1p(fp), math.log1p(bp), math.log1p(up / max(fp, 1)), math.log1p(down / max(bp, 1)),
            math.log1p(float(f.get("iat_mean_ms", 0))), math.log1p(float(f.get("iat_max_ms", 0))),
            float(e.get("kind") == "quic"), float(bool(e.get("tls13"))), float(e.get("cipher_count", 0)),
            float(e.get("extension_count", 0)), float(bool(e.get("alpn"))), float(e.get("sni_len", 0) > 0),
            float(e.get("sni_len", 0)), float(e.get("session_id_len", 0)), float(len(e.get("key_share", []))),
            math.log1p(hs) if hs is not None else -1.0, float(e.get("kind") == "tls" and e.get("ja4") is not None),
            *sizes]


class EncryptedAnomalyModel:
    """Isolation Forest on normal encrypted flows. Higher score = less like normal traffic."""

    def __init__(self, seed: int = 0):
        from sklearn.ensemble import IsolationForest
        self.forest = IsolationForest(n_estimators=300, max_samples=512, random_state=seed)
        self.threshold = math.inf

    def fit(self, flows) -> "EncryptedAnomalyModel":
        self.forest.fit(np.array([vector(f) for f in flows], float))
        return self

    def score(self, flows) -> np.ndarray:
        if not flows:
            return np.zeros(0)
        return -self.forest.score_samples(np.array([vector(f) for f in flows], float))

    def calibrate(self, flows, fpr: float = ANOMALY_FPR) -> float:
        """The lowest threshold that flags at most ``fpr`` of these normal flows."""
        s = np.sort(self.score(flows))
        allowed = int(math.floor(fpr * len(s)))
        self.threshold = float(s[len(s) - allowed - 1]) if len(s) else math.inf    # flag scores strictly above
        return self.threshold


# ------------------------------------------------------------------ together
CATEGORY_ORDER = ("C2", "EXFILTRATION", "UNKNOWN_CLIENT", "ANOMALOUS")


class EncryptedAnalyzer:
    """All four detectors. ``analyze`` takes flows in order of start time; ``src_of`` can remap addresses."""

    def __init__(self, baseline: FingerprintBaseline, model: EncryptedAnomalyModel):
        self.baseline, self.model = baseline, model

    def analyze(self, flows: list[dict], src_of=None) -> list[dict]:
        beacon, volume = BeaconDetector(), VolumeRule()
        scores = self.model.score(flows)
        out = []
        for f, score in zip(flows, scores):
            src = src_of(f) if src_of else f["src_ip"]
            hits = {"fingerprint": self.baseline.check(f, src), "beacon": beacon.observe(f, src),
                    "volume": volume.observe(f, src), "anomaly": bool(score > self.model.threshold)}
            fired = [k for k, v in hits.items() if v]
            category = None
            if hits["beacon"]:
                category = "C2"
            elif hits["volume"]:
                category = "EXFILTRATION"
            elif hits["fingerprint"]:
                category = "UNKNOWN_CLIENT"
            elif hits["anomaly"]:
                up = float(f["features"].get("fwd_data_bytes", 0))
                category = "EXFILTRATION" if up / (up + float(f["features"].get("bwd_data_bytes", 0)) + 1) > 0.8 \
                    else "ANOMALOUS"
            out.append({"verdict": "anomalous" if fired else "benign", "category": category, "fired": fired,
                        "fingerprint": hits["fingerprint"], "beacon": hits["beacon"], "volume": hits["volume"],
                        "anomaly_score": round(float(score), 5)})
        return out
