"""End-to-end: train a tiny ensemble, run it through the pipeline and the REST API."""
import os

import numpy as np
import pytest

from ngfw.data.preprocess import Preprocessor, make_splits
from ngfw.data.schema import SEQ_CHANNELS, SEQ_LEN
from ngfw.data.synthetic import TrafficGenerator
from ngfw.models.engine import DetectionEngine
from ngfw.xai.explain import explain

POLICY = os.path.join(os.path.dirname(__file__), "..", "config", "policy.yaml")


@pytest.fixture(scope="module")
def model_dir(tmp_path_factory):
    df, S = TrafficGenerator(seed=2).dataset(3000)
    pre = Preprocessor()
    sp = make_splits(df, S, pre, seed=0)
    eng = DetectionEngine.train(sp, pre, members=["cnn", "transformer", "gnn", "ae"], epochs=2)
    d = tmp_path_factory.mktemp("model")
    eng.save(str(d))
    return str(d)


def test_engine_roundtrip_and_explain(model_dir):
    eng = DetectionEngine.load(model_dir)
    df, S = TrafficGenerator(seed=9).dataset(200)
    dets = eng.predict(df, S)
    assert len(dets) == 200
    acc = np.mean([d.label == l for d, l in zip(dets, df["label"])])
    assert acc > 0.8
    i = next(k for k, d in enumerate(dets) if d.label not in ("BENIGN", "ANOMALY"))
    x = explain(eng, df.iloc[[i]], S[i], context=df.iloc[: i + 1])
    assert x["factors"] and x["rationale"]
    assert any(f["feature"] == "__graph__" for f in explain(eng, df.iloc[[i]], S[i], top_k=50)["factors"])


def test_pipeline_contains_attacks(model_dir, tmp_path):
    from ngfw.firewall.pipeline import NGFW
    eng = DetectionEngine.load(model_dir)
    n = NGFW(eng, POLICY, str(tmp_path / "audit.jsonl"))
    gen = TrafficGenerator(seed=4)
    rows, seqs = zip(*[gen.flow("PORTSCAN") for _ in range(30)] + [gen.flow("BENIGN") for _ in range(30)])
    import pandas as pd
    evs = n.process(pd.DataFrame(rows), np.stack(seqs))
    assert n.summary()["threats"] > 0
    assert len(n.fw.rules) > 0
    # second wave from the same scanner is dropped by the rule fast path
    rows2, seqs2 = zip(*[gen.flow("PORTSCAN") for _ in range(20)])
    evs2 = n.process(pd.DataFrame(rows2), np.stack(seqs2))
    assert sum(e["label"] == "RULE_MATCH" for e in evs2) > 0
    from ngfw.audit import AuditLog
    assert AuditLog.verify(str(tmp_path / "audit.jsonl"))["valid"]


def test_deterministic_protection_blocks_scan(model_dir, tmp_path):
    """A port scan is stopped by the deterministic fast-path, independent of the model."""
    import pandas as pd

    from ngfw.firewall.pipeline import NGFW
    eng = DetectionEngine.load(model_dir)
    n = NGFW(eng, POLICY, str(tmp_path / "audit.jsonl"))
    probe = {"fwd_pkts": 1, "bwd_pkts": 0, "fwd_bytes": 60, "bwd_bytes": 0,
             "syn_cnt": 1, "ack_cnt": 0, "proto_tcp": 1, "proto_udp": 0}
    rows = [{"flow_id": f"s{p}", "src_ip": "203.0.113.9", "dst_ip": "10.20.0.10", "dst_port": p,
             "user": "-", "ts": 1_000.0 + p * 0.01, **probe} for p in range(1, 25)]
    seqs = np.zeros((len(rows), SEQ_LEN, SEQ_CHANNELS), np.float32)
    evs = n.process(pd.DataFrame(rows), seqs)
    # the deterministic layer fired (its own event + counter), proving coverage without the model
    assert any(e.get("detector") == "portscan" and e["action"] == "BLOCK" for e in evs)
    assert n.summary()["protection"]["by_detector"]["PORTSCAN"] >= 1
    # and the scanner is now blocked at the firewall
    assert any(r["action"] == "BLOCK" and r["src_ip"] == "203.0.113.9" for r in n.fw.list())


def test_failsafe_monitors_when_model_errors(model_dir, tmp_path):
    """If the detection engine throws, deterministic enforcement stays on and flows are logged,
    never silently allowed (fail-safe, not fail-open)."""
    import pandas as pd

    from ngfw.firewall.pipeline import NGFW
    eng = DetectionEngine.load(model_dir)
    n = NGFW(eng, POLICY, str(tmp_path / "audit.jsonl"))
    n.engine.predict = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom"))
    rows = [{"flow_id": "b1", "src_ip": "10.10.1.5", "dst_ip": "10.20.0.10", "dst_port": 443,
             "user": "-", "ts": 2_000.0, "fwd_pkts": 10, "bwd_pkts": 10, "proto_tcp": 1}]
    evs = n.process(pd.DataFrame(rows), np.zeros((1, SEQ_LEN, SEQ_CHANNELS), np.float32))
    assert evs[0]["action"] == "MONITOR" and evs[0]["label"] == "UNINSPECTED"
    assert n.summary()["model_errors"] >= 1


def test_api(model_dir, tmp_path, monkeypatch):
    monkeypatch.setenv("NGFW_MODEL_DIR", model_dir)
    monkeypatch.setenv("NGFW_AUDIT", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("SIM_AUTOSTART", "0")
    monkeypatch.setenv("AUTH_DISABLED", "1")  # exercise functionality; RBAC is tested in test_production
    import importlib

    import ngfw.api.server as server
    importlib.reload(server)
    from fastapi.testclient import TestClient
    c = TestClient(server.app)
    r = c.post("/api/v1/flows", json=[{"src_ip": "10.10.1.12", "dst_ip": "8.8.8.8", "dst_port": 443,
                                        "features": {"fwd_pkts": 10, "bwd_pkts": 12, "is_encrypted": 1}}])
    assert r.status_code == 200 and r.json()[0]["label"]
    assert c.get("/api/v1/summary").json()["flows"] == 1
    assert c.post("/api/v1/access/evaluate", json={"user": "x", "role": "employee", "device": "d",
                                                   "resource": "intranet-portal"}).json()["decision"] in ("ALLOW", "STEP_UP")
    assert len(c.get("/api/v1/soar/playbooks").json()) == 6
    rid = c.post("/api/v1/rules", json={"action": "BLOCK", "src_ip": "6.6.6.6"}).json()["rule_id"]
    assert c.delete(f"/api/v1/rules/{rid}").status_code == 200
    assert c.post("/api/v1/simulator/attack").status_code == 200
    assert c.get("/metrics").status_code == 200
    # ext_authz Zero Trust enforcement point
    az = c.get("/authz/payroll", headers={"x-user": "f1", "x-role": "finance", "x-device": "10.10.3.10",
                                          "x-mfa": "true", "x-forwarded-for": "10.10.3.10"})
    assert az.status_code in (200, 401, 403) and az.headers.get("x-cs-decision")
