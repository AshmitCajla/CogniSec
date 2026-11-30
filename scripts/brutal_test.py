"""Brutal test battery — hammer a running CogniSecure deployment and check it holds up.

Unlike the unit tests (which check components in isolation), this pounds the *live API* with
adversarial, oversized, high-volume, and evasive traffic and verifies the system stays healthy,
bounds its memory, detects attacks, keeps false positives low, and actually enforces.

    python -m scripts.brutal_test --api http://localhost:8000

Writes artifacts/brutal_test.json and prints a pass/fail table.
"""
from __future__ import annotations

import argparse
import json
import os
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _post(api, path, payload, timeout=20):
    req = urllib.request.Request(api + path, json.dumps(payload).encode(), {"Content-Type": "application/json",
                                  "X-API-Key": os.getenv("NGFW_API_KEY", "")})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception as e:
        return None, str(e)


def _get(api, path, timeout=10):
    try:
        req = urllib.request.Request(api + path, headers={"X-API-Key": os.getenv("NGFW_API_KEY", "")})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except Exception:
        return None


def _flows_from_generator(n, mix=None):
    """Build realistic FlowIn-shaped flows (tabular features + packet sequence + ground-truth label)
    from the synthetic generator. The sequence matters — the CNN/LSTM/Transformer members read it,
    so omitting it cripples the ensemble and inflates false positives."""
    import numpy as np

    from ngfw.data.schema import TABULAR_FEATURES
    from ngfw.data.synthetic import TrafficGenerator
    g = TrafficGenerator(seed=int(time.time()) % 9999)
    df, S = g.dataset(n, mix=mix)       # S[i] is the normalised (SEQ_LEN, 2) sequence
    out = []
    for i, (_, row) in enumerate(df.iterrows()):
        feats = {k: float(row[k]) for k in TABULAR_FEATURES if k in row}
        seq = S[i]
        sizes = seq[:, 0] * 1500.0                              # invert size/1500
        iats = np.expm1(np.clip(seq[:, 1] * 10.0, 0, 20))       # invert log1p(iat)/10
        k = int(np.count_nonzero(sizes)) or 1
        out.append({"src_ip": str(row["src_ip"]), "dst_ip": str(row["dst_ip"]), "dst_port": int(row["dst_port"]),
                    "features": feats, "packet_sizes": [round(float(x), 1) for x in sizes[:k]],
                    "packet_iats_ms": [round(float(x), 3) for x in iats[:k]], "_label": row["label"]})
    return out


def _strip(flows):
    return [{k: v for k, v in f.items() if k != "_label"} for f in flows]


# ----------------------------------------------------------------- the battery
def t_health(api):
    h = _get(api, "/healthz")
    return bool(h and h.get("ok")), f"model_loaded={h and h.get('model_loaded')}"


def t_malformed_input(api):
    """Garbage/oversized payloads must be rejected or handled — never crash the firewall."""
    cases = [
        [{"src_ip": "1.2.3.4", "dst_ip": "5.6.7.8", "dst_port": 99999}],          # bad port
        [{"src_ip": "x" * 5000, "dst_ip": "5.6.7.8", "dst_port": 80}],            # huge string
        [{"src_ip": "1.2.3.4", "dst_ip": "5.6.7.8", "dst_port": 80,
          "packet_sizes": [0.0] * 100000}],                                        # oversized list
        [{"src_ip": "1.2.3.4", "dst_ip": "5.6.7.8", "dst_port": 80,
          "features": {str(i): 1.0 for i in range(10000)}}],                       # feature flood
        [{"src_ip": "1.2.3.4", "dst_ip": "5.6.7.8", "dst_port": 80,
          "features": {"fwd_pkts": float("inf")}}],                                # non-finite
        [{"bad": "schema"}],                                                        # missing required
        list(range(2000)),                                                          # oversized batch, wrong type
    ]
    rejected = 0
    for c in cases:
        code, _ = _post(api, "/api/v1/flows", c)
        if code is None or code >= 400:
            rejected += 1
    healthy_after = bool((_get(api, "/healthz") or {}).get("ok"))
    ok = healthy_after and rejected >= len(cases) - 1   # allow the inf case to pass through sanitised
    return ok, f"{rejected}/{len(cases)} payloads rejected; API healthy after={healthy_after}"


def t_throughput(api, total=2000, batch=200):
    flows = _strip(_flows_from_generator(batch))
    t0 = time.time()
    posted = 0
    for _ in range(total // batch):
        code, _ = _post(api, "/api/v1/flows", flows)
        if code == 200:
            posted += batch
    dt = time.time() - t0
    rate = posted / dt if dt else 0
    healthy = bool((_get(api, "/healthz") or {}).get("ok"))
    return (rate > 200 and healthy), f"{rate:.0f} flows/s over {posted} flows; healthy={healthy}"


def _post_chunked(api, flows, chunk=150, timeout=90):
    """Post in small chunks (robust under load) and aggregate the returned events."""
    evs = []
    for i in range(0, len(flows), chunk):
        code, part = _post(api, "/api/v1/flows", flows[i:i + chunk], timeout=timeout)
        if code != 200 or not isinstance(part, list):
            return None
        evs += part
    return evs


def t_detection_coverage(api):
    """Attack flows of every class should mostly be flagged (not called BENIGN)."""
    mix = {c: 1 for c in ("DOS", "DDOS", "PORTSCAN", "BRUTEFORCE", "WEB_ATTACK", "BOTNET_C2",
                          "EXFILTRATION", "MALWARE_DELIVERY", "DNS_TUNNEL", "LATERAL_MOVEMENT")}
    flows = _flows_from_generator(300, mix=mix)
    evs = _post_chunked(api, _strip(flows))
    if evs is None:
        return False, "post failed"
    flagged = sum(1 for e in evs if e.get("label") not in ("BENIGN", None))
    rate = flagged / len(evs) if evs else 0
    return rate > 0.85, f"detection rate {rate:.3f} over {len(evs)} attack flows"


def t_benign_fp(api):
    """MODEL false positives on benign flows — counting only blocks the micro-segmentation policy
    ALLOWED (so a policy default-deny is not scored as a model error)."""
    flows = _flows_from_generator(300, mix={"BENIGN": 1})
    evs = _post_chunked(api, _strip(flows))
    if evs is None:
        return False, "post failed"
    # True MODEL false positives: only flows the model actually scored this run (exclude fast-path
    # RULE_MATCH against rules left by earlier attacks) and that the Zero-Trust policy allowed.
    scored = [e for e in evs if e.get("label") not in ("RULE_MATCH", "UNINSPECTED", None)]
    seg_ok = [e for e in scored if (e.get("segmentation") or {}).get("allowed", True)]
    fp = sum(1 for e in seg_ok if e.get("action") in ("BLOCK", "ISOLATE"))
    rate = fp / len(seg_ok) if seg_ok else 0.0
    rule_hits = sum(1 for e in evs if e.get("label") == "RULE_MATCH")
    return rate < 0.10, (f"model FP {rate:.3f} on {len(seg_ok)} policy-allowed benign flows "
                         f"({rule_hits} others hit pre-existing attack rules)")


def t_memory_bound_flood(api):
    """A spoofed-source flood must not grow tracked state without bound."""
    for b in range(4):
        flows = [{"src_ip": f"198.51.{b}.{i % 256}", "dst_ip": "10.20.0.10", "dst_port": 1 + i,
                  "features": {"fwd_pkts": 1, "proto_tcp": 1, "syn_cnt": 1, "fwd_bytes": 60}} for i in range(500)]
        _post(api, "/api/v1/flows", flows)
    tracked = ((_get(api, "/api/v1/summary") or {}).get("protection") or {}).get("tracked_sources", 0)
    return tracked <= 60000, f"tracked_sources={tracked} after 2000 spoofed sources (bounded)"


def t_deterministic_block(api):
    """A single-source port scan must trip the deterministic engine and create a block rule."""
    src = "203.0.113.200"
    scan = [{"src_ip": src, "dst_ip": "10.20.0.10", "dst_port": p,
             "features": {"fwd_pkts": 1, "bwd_pkts": 0, "fwd_bytes": 60, "syn_cnt": 1, "ack_cnt": 0, "proto_tcp": 1}}
            for p in range(1, 40)]
    _post(api, "/api/v1/flows", scan)
    rules = _get(api, "/api/v1/rules") or []
    blocked = any(r.get("src_ip") == src and r.get("action") in ("BLOCK", "ISOLATE") for r in rules)
    return blocked, f"deterministic block rule for scanner present={blocked}"


def t_evasion_resilience(api):
    """Feature-perturbed scan flows should still be blocked (behaviour, not features)."""
    import random
    src = "203.0.113.201"
    rnd = random.Random(0)
    scan = [{"src_ip": src, "dst_ip": "10.20.0.10", "dst_port": p,
             "features": {"fwd_pkts": 1, "bwd_pkts": 0,
                          "fwd_bytes": 60 * (1 + 0.5 * rnd.uniform(-1, 1)),
                          "iat_mean_ms": 100 * rnd.random(), "duration_ms": 50 * rnd.random(),
                          "syn_cnt": 1, "ack_cnt": 0, "proto_tcp": 1}} for p in range(1, 40)]
    _post(api, "/api/v1/flows", scan)
    rules = _get(api, "/api/v1/rules") or []
    blocked = any(r.get("src_ip") == src and r.get("action") in ("BLOCK", "ISOLATE") for r in rules)
    return blocked, f"evasive scanner still blocked={blocked}"


BATTERY = [
    ("API health", t_health),
    ("Malformed-input resilience (no crash/DoS)", t_malformed_input),
    ("Throughput under load", t_throughput),
    ("Detection coverage (all attack classes)", t_detection_coverage),
    ("Benign false-positive rate", t_benign_fp),
    ("Memory bound under spoofed-source flood", t_memory_bound_flood),
    ("Deterministic block on port scan", t_deterministic_block),
    ("Evasion resilience (feature perturbation)", t_evasion_resilience),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://localhost:8000")
    ap.add_argument("--out", default=os.path.join(ROOT, "artifacts", "brutal_test.json"))
    a = ap.parse_args()
    if not _get(a.api, "/healthz"):
        print(f"[brutal] cannot reach {a.api} — start a deployment first (make demo --keep-up, or make run).")
        raise SystemExit(2)
    results = []
    print(f"\n  BRUTAL TEST — target {a.api}\n" + "=" * 62)
    for name, fn in BATTERY:
        try:
            ok, detail = fn(a.api)
        except Exception as e:
            ok, detail = False, f"exception: {e}"
        print(f"  {'PASS' if ok else 'FAIL'}  {name:46s} {detail}")
        results.append({"name": name, "pass": bool(ok), "detail": detail})
    passed = sum(r["pass"] for r in results)
    print("=" * 62 + f"\n  {passed}/{len(results)} checks passed\n")
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    json.dump({"target": a.api, "passed": passed, "total": len(results), "results": results,
               "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, open(a.out, "w"), indent=2)
    print(f"  -> {a.out}")
    raise SystemExit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
