import json
import os
import time

import numpy as np
import pytest
import torch

from ngfw.audit import AuditLog
from ngfw.capture.pcap_flows import parse_client_hello
from ngfw.data.preprocess import Preprocessor, balance, make_splits
from ngfw.data.schema import ATTACK_CLASSES, SEQ_CHANNELS, SEQ_LEN, TABULAR_FEATURES
from ngfw.data.synthetic import TrafficGenerator
from ngfw.federated.fedavg import aggregate, mask_updates
from ngfw.firewall.enforcer import Enforcer, Rule
from ngfw.rl.agent import ACTIONS, FirewallEnv, RewardModel, ThresholdPolicy, evaluate_policy, make_state
from ngfw.soar.playbooks import PLAYBOOK_BY_LABEL, SOAREngine
from ngfw.zerotrust.pdp import AccessRequest, PolicyDecisionPoint
from ngfw.zerotrust.ueba import UEBA

POLICY = os.path.join(os.path.dirname(__file__), "..", "..", "config", "policy.yaml")


@pytest.fixture(scope="module")
def data():
    return TrafficGenerator(seed=1).dataset(1500)


def test_generator_shapes_and_consistency(data):
    df, S = data
    assert S.shape == (len(df), SEQ_LEN, SEQ_CHANNELS)
    assert set(TABULAR_FEATURES) <= set(df.columns)
    assert set(df["label"]) <= set(ATTACK_CLASSES)
    # flow stats are computed from packets -> packet counts must match
    assert (df["fwd_pkts"] + df["bwd_pkts"] >= 1).all()
    enc = df[df["is_encrypted"] == 1]
    assert (enc["dst_port"].isin([443, 8443, 4444, 8080])).all()


def test_preprocess_and_balance(data):
    df, S = data
    pre = Preprocessor()
    sp = make_splits(df, S, pre, seed=0)
    assert sp.X_tr.dtype == np.float32 and np.isfinite(sp.X_tr).all()
    Xb, Sb, yb = balance(sp.X_tr, sp.S_tr, sp.y_tr)
    counts = np.bincount(yb)
    assert counts[counts > 0].min() >= np.median(np.bincount(sp.y_tr)[np.bincount(sp.y_tr) > 0]) * 0.8
    assert Sb.shape[1:] == (SEQ_LEN, SEQ_CHANNELS)


def test_pdp_rbac_jit_and_risk():
    pdp = PolicyDecisionPoint(POLICY, UEBA())
    # role not entitled
    d = pdp.evaluate(AccessRequest("u1", "employee", "10.10.1.10", "payroll-app"))
    assert d.decision == "DENY"
    # MFA required
    d = pdp.evaluate(AccessRequest("f1", "finance", "10.10.3.10", "payroll-app", src_ip="10.10.3.10"))
    assert d.decision == "STEP_UP"
    d = pdp.evaluate(AccessRequest("f1", "finance", "10.10.3.10", "payroll-app", mfa_passed=True, src_ip="10.10.3.10"))
    assert d.decision == "ALLOW" and d.session_id
    # JIT-only resource without grant -> deny, with grant -> allow
    req = AccessRequest("dev1", "developer", "10.10.2.10", "customer-db", "read", mfa_passed=True, src_ip="10.10.2.10")
    assert pdp.evaluate(req).decision == "DENY"
    g = pdp.request_jit("dev1", "developer", "customer-db", ["read"], "incident 42", 10)
    assert g.status == "APPROVED"
    assert pdp.evaluate(req).decision == "ALLOW"
    # JEA: action outside scope
    req.action = "admin"
    assert pdp.evaluate(req).decision == "DENY"
    # risk spike -> session revoked by continuous verification
    for _ in range(12):
        pdp.ueba.observe_auth_failure("f1")
    pdp.ueba.profile("f1").threat = 0.99
    revoked = pdp.reevaluate_sessions()
    assert any(r["user"] == "f1" for r in revoked)


def test_segmentation_default_deny():
    pdp = PolicyDecisionPoint(POLICY)
    assert pdp.path_allowed("10.10.1.10", "10.20.0.10", 443)[0]
    assert not pdp.path_allowed("10.10.1.10", "10.30.0.10", 5432)[0]  # corp -> db
    assert not pdp.path_allowed("10.40.0.10", "10.10.1.10", 22)[0]  # iot -> corp


def test_ueba_flags_off_baseline_volume():
    u = UEBA(warmup=10)
    t0 = 1_790_000_000 + 10 * 3600
    for i in range(60):
        u.observe_flow("alice", ts=t0 + i * 60, bytes_out=2000 + i, dst="1.1.1.1", device="10.10.1.10", now=t0)
    base = u.risk("alice")
    p = u.observe_flow("alice", ts=t0 + 14 * 3600, bytes_out=5e8, dst="9.9.9.9", device="10.10.9.9", now=t0)
    assert p.risk > base + 30
    assert {"volume", "new_device"} <= set(p.factors)


def test_enforcer_priority_ttl():
    fw = Enforcer()
    fw.add(Rule("RATE_LIMIT", src_ip="1.2.3.4"))
    fw.add(Rule("BLOCK", src_ip="1.2.3.4", dst_port=22))
    assert fw.check("1.2.3.4", "10.20.0.10", 22).action == "BLOCK"
    assert fw.check("1.2.3.4", "10.20.0.10", 80).action == "RATE_LIMIT"
    fw.add(Rule("ISOLATE", src_ip="10.10.1.20", ttl_seconds=0))
    assert fw.check("8.8.8.8", "10.10.1.20", 443).action == "ISOLATE"
    time.sleep(0.01)
    assert fw.expire() == 1
    assert fw.check("8.8.8.8", "10.10.1.20", 443) is None


def test_soar_compromised_host_playbook():
    fw, pdp = Enforcer(), PolicyDecisionPoint(POLICY)
    soar = SOAREngine(fw, pdp)
    ev = {"flow_id": "f1", "label": "BOTNET_C2", "confidence": 0.97, "src_ip": "10.10.1.15", "dst_ip": "45.1.2.3",
          "user": "aarav.00"}
    run = soar.run(PLAYBOOK_BY_LABEL["BOTNET_C2"], ev)
    # the firewall is simulated here and no notifier is set up, so neither step may say "ok"
    assert {s["action"]: s["status"] for s in run.steps} == {
        "capture_forensics": "ok", "isolate_internal_host": "simulated", "block_external_peer": "simulated",
        "revoke_user_sessions": "ok", "open_ticket": "ok", "notify": "not_applicable"}
    assert run.status == "simulated"
    assert fw.check("10.10.1.15", "10.20.0.10", 443).action == "ISOLATE"
    assert fw.check("10.20.0.10", "45.1.2.3", 443).action == "BLOCK"
    assert soar.tickets[0]["priority"] == "P1"
    assert len(PLAYBOOK_BY_LABEL) >= 8 and len({p.pb_id for p in PLAYBOOK_BY_LABEL.values()}) >= 5


def test_audit_chain_detects_tampering(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLog(str(p))
    for i in range(5):
        log.append({"flow_id": f"f{i}", "label": "DOS", "action": "BLOCK"})
    assert AuditLog.verify(str(p))["valid"]
    lines = p.read_text().splitlines()
    rec = json.loads(lines[2])
    rec["record"]["action"] = "ALLOW"
    lines[2] = json.dumps(rec)
    p.write_text("\n".join(lines) + "\n")
    v = AuditLog.verify(str(p))
    assert not v["valid"] and v["broken_at_line"] == 3


def test_secure_aggregation_masks_cancel():
    ups = [torch.randn(1000) for _ in range(4)]
    masked = mask_updates(ups, seed=5)
    assert not torch.allclose(masked[0], ups[0])  # individual update hidden
    assert torch.allclose(torch.stack(masked).sum(0), torch.stack(ups).sum(0), atol=1e-3)


def test_robust_aggregation_resists_boosted_update():
    honest = [torch.ones(50) + 0.1 * torch.randn(50) for _ in range(3)]
    evil = -50 * torch.ones(50)
    avg = aggregate(honest + [evil], [1, 1, 1, 1], method="fedavg")
    rob = aggregate(honest + [evil], [1, 1, 1, 1], method="robust")
    assert avg.mean() < 0 < rob.mean()


def test_rl_env_and_threshold_policy():
    probs = np.eye(len(ATTACK_CLASSES))[0].astype(np.float32)
    ben = {"probs": probs, "threat": 0.0, "anomaly": 0.5, "user_risk": 5, "crit": 0.4, "enc": 1.0, "malicious": False,
           "volumetric": False}
    mal = {**ben, "probs": np.eye(len(ATTACK_CLASSES))[6].astype(np.float32), "threat": 1.0, "malicious": True}
    env = FirewallEnv([[ben] * 5, [mal] * 5], RewardModel())
    res = evaluate_policy(ThresholdPolicy(0.5), env)
    assert res["false_positive_blocks"] == 0 and res["attack_flows_allowed"] == 0
    s = make_state(probs, 0.1, 0.2, 10, 0.5, 1, 2, False)
    assert s.shape == (len(ATTACK_CLASSES) + 7,) and len(ACTIONS) == 4


def test_client_hello_parser():
    # minimal TLS 1.3 ClientHello with SNI "example.com" and supported_versions(0x0304)
    sni = b"example.com"
    sni_ext = b"\x00\x00" + (len(sni) + 5).to_bytes(2, "big") + (len(sni) + 3).to_bytes(2, "big") + b"\x00" + \
        len(sni).to_bytes(2, "big") + sni
    sv_ext = b"\x00\x2b\x00\x03\x02\x03\x04"
    exts = sni_ext + sv_ext
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x00\x04\x13\x01\x13\x02" + b"\x01\x00" + len(exts).to_bytes(2, "big") + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    rec = b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs
    out = parse_client_hello(rec)
    assert out["sni"] == "example.com" and out["tls13"] and out["cipher_suites_cnt"] == 2 and out["extensions_cnt"] == 2
