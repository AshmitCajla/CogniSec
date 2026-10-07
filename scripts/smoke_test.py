"""One-command readiness check for the whole prototype.

Exercises every major subsystem against the bundled trained model and prints a PASS/FAIL table.
Run it after `make install` to confirm the system is working end to end:

    python -m scripts.smoke_test            # memory backend (no dependencies)
    NGFW_STATE=redis python -m scripts.smoke_test   # also checks the shared Redis state path

Exit code is non-zero if any check fails, so it can gate CI.
"""
from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

MODEL = os.getenv("NGFW_MODEL_DIR", "artifacts/model")
results: dict[str, bool] = {}


def check(name: str, fn):
    try:
        ok = fn()
        results[name] = bool(ok)
    except Exception as e:
        results[name] = False
        print(f"    [{name}] error: {e}")


def c_detection():
    from ngfw.data.synthetic import TrafficGenerator
    from ngfw.models.engine import DetectionEngine
    eng = DetectionEngine.load(MODEL)
    df, S = TrafficGenerator(seed=777).dataset(400)
    dets = eng.predict(df, S)
    tp = sum(1 for d, l in zip(dets, df.label) if l != "BENIGN" and d.label != "BENIGN")
    fn = sum(1 for d, l in zip(dets, df.label) if l != "BENIGN" and d.label == "BENIGN")
    fp = sum(1 for d, l in zip(dets, df.label) if l == "BENIGN" and d.label != "BENIGN")
    rec = tp / (tp + fn) if tp + fn else 0
    prec = tp / (tp + fp) if tp + fp else 0
    print(f"    detection: precision={prec:.3f} recall={rec:.3f}")
    return rec > 0.8 and prec > 0.8


def c_onnx():
    from ngfw.data.synthetic import TrafficGenerator
    from ngfw.serving.onnx_engine import OnnxDetectionEngine
    if not os.path.exists(os.path.join(MODEL, "onnx", "cnn.onnx")):
        from ngfw.serving.onnx_export import export, fit_serving_meta
        export(MODEL)
        fit_serving_meta(MODEL)
    df, S = TrafficGenerator(seed=9).dataset(300)
    g = OnnxDetectionEngine(MODEL, use_gnn=True).predict(df, S)
    ng = OnnxDetectionEngine(MODEL, use_gnn=False).predict(df, S)
    return len(g) == 300 and len(ng) == 300


def c_pipeline_and_soar():
    from ngfw.data.synthetic import TrafficGenerator
    from ngfw.firewall.pipeline import NGFW
    from ngfw.models.engine import DetectionEngine
    from ngfw.soar.safety import SafetyController
    eng = DetectionEngine.load(MODEL)
    n = NGFW(eng, "config/policy.yaml", "/tmp/cs_smoke_audit.jsonl", safety=SafetyController("assisted"), metrics=True)
    g = TrafficGenerator(seed=4)
    rows, seqs = zip(*([g.flow("BOTNET_C2") for _ in range(10)] + [g.flow("BENIGN") for _ in range(20)]))
    n.process(pd.DataFrame(rows), np.stack(seqs))
    print(f"    pipeline: {n.summary()['threats']} threats, {len(n.fw.rules)} rules, "
          f"{len(n.safety.list_pending())} pending approvals")
    return n.summary()["threats"] > 0 and len(n.fw.rules) > 0


def c_zero_trust():
    from ngfw.zerotrust.pdp import AccessRequest, PolicyDecisionPoint
    pdp = PolicyDecisionPoint("config/policy.yaml")
    deny = pdp.evaluate(AccessRequest("u", "employee", "d", "payroll-app")).decision == "DENY"
    allow = pdp.evaluate(AccessRequest("f", "finance", "10.10.3.10", "payroll-app", mfa_passed=True,
                                       src_ip="10.10.3.10")).decision == "ALLOW"
    return deny and allow


def c_audit_chain():
    from ngfw.audit import AuditLog
    p = "/tmp/cs_smoke_chain.jsonl"
    if os.path.exists(p):
        os.remove(p)
    log = AuditLog(p)
    for i in range(5):
        log.append({"flow_id": f"f{i}", "action": "BLOCK"})
    ok = AuditLog.verify(p)["valid"]
    lines = open(p).read().splitlines()
    import json
    rec = json.loads(lines[2]); rec["record"]["action"] = "ALLOW"; lines[2] = json.dumps(rec)
    open(p, "w").write("\n".join(lines) + "\n")
    tampered = not AuditLog.verify(p)["valid"]
    return ok and tampered


def c_secure_agg():
    from ngfw.federated.secure_agg import Participant, aggregate_masked
    nodes = [Participant(f"o{i}") for i in range(4)]
    peers = {n.node_id: n.pk for n in nodes}
    ups = [np.random.randn(500) for _ in range(4)]
    masked = [n.masked_update(u, peers) for n, u in zip(nodes, ups)]
    hidden = not np.allclose(masked[0], ups[0])
    cancels = np.allclose(aggregate_masked(masked), np.stack(ups).sum(0), atol=1e-6)
    return hidden and cancels


def c_safety_guardrails():
    from ngfw.soar.safety import SafetyController
    sc = SafetyController("assisted")
    protected = sc.decide("isolate_internal_host", {}, {"src_ip": "10.30.0.10"})[0] == "skip"
    queued = sc.decide("isolate_internal_host", {}, {"src_ip": "10.10.1.9"})[1] is not None
    auto = sc.decide("block_source", {}, {"src_ip": "8.8.8.8"})[0] == "execute"
    return protected and queued and auto


def c_drift():
    from ngfw.data.synthetic import TrafficGenerator
    from ngfw.mlops.drift import DriftBaseline, DriftMonitor
    df, _ = TrafficGenerator(seed=1).dataset(3000)
    base = DriftBaseline.fit(df)
    shifted, _ = TrafficGenerator(seed=2).dataset(2000)
    shifted["bytes_per_s"] *= 40; shifted["fwd_pkts"] += 400; shifted["duration_ms"] *= 15
    m = DriftMonitor(base); m.observe(shifted.to_dict("records"))
    return m.evaluate()["retrain_recommended"]


def c_state_backend():
    backend = os.getenv("NGFW_STATE", "memory")
    from ngfw.firewall.enforcer import Enforcer, Rule
    from ngfw.state.store import make_store
    s = make_store(backend)
    e1, e2 = Enforcer(store=s, cache_ttl=0), Enforcer(store=s, cache_ttl=0)
    e1.add(Rule("BLOCK", src_ip="9.9.9.9", ttl_seconds=60))
    shared = e2.check("9.9.9.9", "10.0.0.1", 443) is not None
    print(f"    state backend: {backend} ({'shared across instances' if shared else 'FAILED'})")
    return shared


def main():
    print("=" * 60)
    print(" CogniSecure prototype readiness check")
    print("=" * 60)
    t0 = time.time()
    check("detection_engine", c_detection)
    check("onnx_serving", c_onnx)
    check("pipeline_and_soar", c_pipeline_and_soar)
    check("zero_trust_pdp", c_zero_trust)
    check("audit_hash_chain", c_audit_chain)
    check("secure_aggregation", c_secure_agg)
    check("safe_automation_guardrails", c_safety_guardrails)
    check("drift_detection", c_drift)
    check("shared_state_backend", c_state_backend)
    print("=" * 60)
    for k, v in results.items():
        print(f"  {'PASS' if v else 'FAIL'}  {k}")
    print("=" * 60)
    passed = sum(results.values())
    print(f"  {passed}/{len(results)} checks passed in {time.time() - t0:.0f}s")
    print("  READY" if passed == len(results) else "  NOT READY — see failures above")
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
