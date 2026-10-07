"""Layered-defense robustness evaluation (Phase 8, companion to scripts/adversarial.py).

scripts/adversarial.py shows the *ML ensemble* can be partly evaded by PGD on attacker-
controllable flow features. This script shows the other half of the story: the deterministic
protection layer catches those same behavioural attacks regardless of feature perturbation,
because it keys on *behaviour over time* — distinct ports/hosts, connection and SYN rates,
auth-port attempts — not on the continuous features PGD can move.

For each behavioural attack it builds a realistic single-source campaign, measures the ML
per-flow detection rate on the clean campaign, then measures the deterministic layer on the
campaign AND on a feature-perturbed ("evaded") copy. The deterministic catch is unchanged by
the perturbation — that invariance is the result worth reporting.

  python -m scripts.layered_robustness --model artifacts/model
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402

from ngfw.data.synthetic import TrafficGenerator  # noqa: E402
from ngfw.firewall.protections import ProtectionConfig, ProtectionEngine  # noqa: E402

# (class, generator label, flows in campaign, expected deterministic detector)
CAMPAIGNS = [
    ("port scan", "PORTSCAN", 40, "portscan"),
    ("SSH brute force", "BRUTEFORCE", 40, "brute_force"),
    ("connection flood (DoS)", "DOS", 200, "conn_flood"),
    ("SYN/UDP flood (DDoS)", "DDOS", 260, "udp_flood"),
]
ATTACKER = "203.0.113.66"


def _campaign(gen: TrafficGenerator, label: str, n: int, scan_ports: bool) -> list[dict]:
    """One attacker, a tight time burst; realistic per-class features from the generator."""
    rows = []
    for i in range(n):
        row, _seq = gen.flow(label)
        row = dict(row)
        row["src_ip"] = ATTACKER
        row["ts"] = 1000.0 + i * 0.02
        if scan_ports:                       # a scan walks distinct ports on one target
            row["dst_ip"] = "10.20.0.10"
            row["dst_port"] = 1 + i
        rows.append(row)
    return rows


def _evade(rows: list[dict], eps: float) -> list[dict]:
    """Attacker-side feature perturbation: inflate/zero the continuous features PGD would move,
    leaving the behaviour (who talks to whom, how often, on what port) intact."""
    out = []
    rng = np.random.default_rng(0)
    for r in rows:
        r = dict(r)
        for k in ("fwd_bytes", "bwd_bytes", "pkt_len_mean", "iat_mean_ms", "duration_ms", "bytes_per_s"):
            if k in r:
                r[k] = float(r[k]) * (1 + eps * rng.uniform(-1, 1))
        out.append(r)
    return out


def _deterministic_catch(rows: list[dict]) -> dict:
    eng = ProtectionEngine(ProtectionConfig())
    tripped_at, detector = None, None
    for i, r in enumerate(rows):
        v = eng.check(str(r["src_ip"]), str(r.get("dst_ip", "10.20.0.10")), int(r.get("dst_port", 80)), r,
                      ts=float(r["ts"]))
        if v is not None and tripped_at is None:
            tripped_at, detector = i + 1, v.detector
    return {"caught": tripped_at is not None, "flows_to_trip": tripped_at, "detector": detector}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="artifacts/model")
    ap.add_argument("--out", default="artifacts/layered_robustness.json")
    ap.add_argument("--no-ml", action="store_true", help="skip the ML measurement (deterministic layer only)")
    a = ap.parse_args()

    eng = None
    if not a.no_ml:
        from ngfw.models.engine import DetectionEngine
        eng = DetectionEngine.load(a.model)
    gen = TrafficGenerator(seed=123)

    results = []
    for name, label, n, _expect in CAMPAIGNS:
        rows = _campaign(gen, label, n, scan_ports=(label == "PORTSCAN"))
        clean = _deterministic_catch(rows)
        evaded = _deterministic_catch(_evade(rows, eps=0.5))
        ml_rate = None
        if eng is not None:
            import pandas as pd
            from ngfw.data.schema import SEQ_CHANNELS, SEQ_LEN
            seqs = np.zeros((len(rows), SEQ_LEN, SEQ_CHANNELS), np.float32)
            dets = eng.predict(pd.DataFrame(rows), seqs)
            ml_rate = round(float(np.mean([d.label not in ("BENIGN", "ANOMALY") for d in dets])), 3)
        r = {"attack": name, "class": label, "campaign_flows": n,
             "ml_perflow_detection": ml_rate,
             "deterministic_clean": clean, "deterministic_evaded": evaded,
             "evasion_robust": clean["caught"] and evaded["caught"]}
        results.append(r)
        print(f"{name:26s} ml/flow={ml_rate}  det_clean={clean['detector']}@{clean['flows_to_trip']}  "
              f"det_evaded={evaded['detector']}@{evaded['flows_to_trip']}  robust={r['evasion_robust']}")

    report = {
        "claim": "The deterministic protection layer catches behavioural attacks and is invariant to "
                 "feature-space evasion, complementing the (partly evadable) ML ensemble.",
        "deterministic_catch_rate": round(float(np.mean([r["deterministic_clean"]["caught"] for r in results])), 3),
        "evasion_robust_rate": round(float(np.mean([r["evasion_robust"] for r in results])), 3),
        "campaigns": results,
    }
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    json.dump(report, open(a.out, "w"), indent=2)
    print(f"\n-> {a.out}  (deterministic catch {report['deterministic_catch_rate']}, "
          f"evasion-robust {report['evasion_robust_rate']})")


if __name__ == "__main__":
    main()
