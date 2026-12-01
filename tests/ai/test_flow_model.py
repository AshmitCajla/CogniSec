"""The live flow model: the same inputs in training and use, honest limits, and safe loading."""
import json
import os
import shutil

import numpy as np
import pandas as pd
import pytest

from ngfw.data import features as F
from ngfw.data.schema import ATTACK_CLASSES
from ngfw.models.flow_engine import FlowEngine, bundled_model, load_engine
from ngfw.models.integrity import ModelIntegrityError

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MODEL = os.path.join(ROOT, "artifacts", "flow_model")
BASE = {"proto_tcp": 1, "fwd_pkts": 6, "bwd_pkts": 5, "duration_ms": 120, "fwd_data_bytes": 400, "bwd_data_bytes": 3000,
        "iat_mean_ms": 11, "iat_std_ms": 9, "iat_max_ms": 40, "fin_cnt": 2, "psh_cnt": 3}


@pytest.fixture(scope="module")
def shipped():
    return FlowEngine.load(MODEL)


@pytest.fixture
def engine(shipped):
    shipped.builder = F.FeatureBuilder()
    return shipped


def flow(i=0, **kw):
    return {"flow_id": f"f{i}", "src_ip": "10.0.0.5", "dst_ip": "93.184.216.34", "dst_port": 443, "ts": 1000.0 + i,
            "outcome": "established", "dns_query": None, **BASE, **kw}


# ------------------------------------------------------------------ features
def test_no_feature_can_identify_a_host_tool_or_lab():
    banned = ("ip", "port_norm", "wellknown", "win", "syn_cnt", "pkt_len", "fwd_bytes", "bwd_bytes", "ttl")
    assert not [f for f in F.FEATURES if any(b in f for b in banned if b != "ip") or f.startswith(("src", "dst", "ip_"))]
    assert set(F.PROVENANCE) == set(F.FEATURES) and all(F.PROVENANCE.values())


def test_the_api_passes_through_everything_the_features_need():
    class Spy(dict):
        read = set()

        def get(self, k, d=None):
            Spy.read.add(k)
            return super().get(k, d)

        def __contains__(self, k):
            Spy.read.add(k)
            return super().__contains__(k)
    for f in ({**BASE}, {"proto_udp": 1, "fwd_bytes": 5}, {"proto_tcp": 1, "bwd_pkts": 1, "rst_cnt": 1}):
        for outcome in (None, "established"):
            F.FeatureBuilder().build("a", "b", 1, 1000, Spy(f), outcome)
    assert Spy.read == F.INPUTS
    from ngfw.api.server import ACCEPTED_FEATURES
    assert F.INPUTS <= ACCEPTED_FEATURES


def test_addresses_ports_and_header_sizes_do_not_change_the_features():
    def build(src, dst, port, **extra):
        b = F.FeatureBuilder()
        return [b.build(src, dst, port, 1000 + i, {**BASE, **extra}, "established") for i in range(3)]
    a = build("10.0.0.5", "8.8.8.8", 443, init_win_fwd=64240, pkt_len_min=60, fwd_bytes=700, dst_port_norm=0.1)
    b = build("fd00::9", "2001:db8::1", 31337, init_win_fwd=1024, pkt_len_min=44, fwd_bytes=999, dst_port_norm=0.9)
    assert a == b


def test_context_uses_only_earlier_flows_from_the_same_source():
    b = F.FeatureBuilder()
    col = {f: i for i, f in enumerate(F.FEATURES)}
    first = b.build("a", "x", 80, 1000, BASE, "refused")
    assert first[col["ctx_flows_60s"]] == 0                         # it does not count itself
    b.build("other", "x", 80, 1001, BASE, "refused")
    second = b.build("a", "y", 81, 1002, BASE, "established")
    assert (second[col["ctx_flows_60s"]], second[col["ctx_failed_ratio"]], second[col["ctx_same_target"]]) == (1, 1, 0)
    assert b.build("a", "y", 81, 1200, BASE, "established")[col["ctx_flows_60s"]] == 0      # the window has passed


def test_context_memory_is_bounded(monkeypatch):
    b = F.FeatureBuilder(max_sources=50)
    for i in range(500):
        b.build(f"s{i}", "d", 80, 1000 + i, BASE, "refused")
    for i in range(F.MAX_HISTORY + 500):
        b.build("busy", "d", i % 65536, 5000 + i / 1000, BASE, "refused")
    assert len(b._src) <= 50 and len(b._src["busy"]) == F.MAX_HISTORY


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), -float("inf"), 1e300, -5, None, "x"], ids=str)
def test_bad_values_give_finite_scores(engine, bad):
    d = engine.predict(pd.DataFrame([flow(**{k: bad for k in BASE})]))[0]
    assert np.isfinite(d.threat_score) and 0 <= d.threat_score <= 1 and d.label in ATTACK_CLASSES


def test_pcap_live_and_api_paths_give_identical_features(tmp_path, api, engine):
    """The mistake that made v1.2.0 useless on real traffic: training and live inputs that differ."""
    scapy = pytest.importorskip("scapy.all")
    from ngfw.capture.pcap_flows import extract
    from ngfw.dataplane.flowtracker import FlowTracker
    from ngfw.dataplane.packet import decode_frame
    E, IP, U = (lambda: scapy.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")), scapy.IP, scapy.UDP

    def T(**kw):        # real packets have options, so header sizes cannot be guessed
        return scapy.TCP(options=[("NOP", None), ("NOP", None), ("Timestamp", (1, 2))], **kw)
    c, s = dict(src="10.0.0.5", dst="10.0.0.9"), dict(src="10.0.0.9", dst="10.0.0.5")
    packets, t = [], 1000.0
    for n in range(4):
        sp = 40000 + n
        for p in (E() / IP(**c) / T(sport=sp, dport=80, flags="S"), E() / IP(**s) / T(sport=80, dport=sp, flags="SA"),
                  E() / IP(**c) / T(sport=sp, dport=80, flags="A"),
                  E() / IP(**c) / T(sport=sp, dport=80, flags="PA") / (b"q" * (50 * (n + 1))),
                  E() / IP(**s) / T(sport=80, dport=sp, flags="PA") / (b"r" * 900),
                  E() / IP(**c) / T(sport=sp, dport=80, flags="FA"), E() / IP(**s) / T(sport=80, dport=sp, flags="FA")):
            t += 0.013
            p.time = t
            packets.append(p)
    packets.append(E() / IP(**c) / U(sport=5000, dport=53) / scapy.DNS(rd=1, qd=scapy.DNSQR(qname="www.example.com")))
    packets[-1].time = t + 0.01
    path = str(tmp_path / "x.pcap")
    scapy.wrpcap(path, packets)

    def build(flows):
        b = F.FeatureBuilder()
        return np.array([b.build(f["src_ip"], f["dst_ip"], f["dst_port"], f["ts"], f["features"], f["outcome"],
                                 f["dns_query"]) for f in flows])
    from_pcap = extract(path, idle_timeout_s=15, as_reported=True)
    tracker, live = FlowTracker(idle_timeout_s=15), []
    for raw in scapy.rdpcap(path):
        p = decode_frame(bytes(raw), 1, float(raw.time))[0]
        done = tracker.observe(p)[1]
        if done:
            live.append(done)
    live += tracker.prune_idle(float("inf"))
    want = build(from_pcap)
    assert len(want) == 5 and from_pcap[-1]["dns_query"] == "www.example.com"
    np.testing.assert_allclose(build(live), want, rtol=1e-6, atol=1e-6)

    n, seen = api.server.ngfw(), []
    assert n.flow_model
    real = n.engine.observe
    n.engine.observe = lambda df: seen.append(real(df)) or seen[-1]
    sent = json.loads(json.dumps(live))         # exactly what a sensor posts
    r = api.post("/api/v1/flows", json=sent, headers=api.tok["collector"])
    assert r.status_code == 200, r.text
    np.testing.assert_allclose(seen[0], F.transform(want), rtol=1e-5, atol=1e-5)


def test_flows_with_different_fields_in_one_batch_stay_correct(api):
    """Batching them used to turn missing values into NaN. That broke the live event feed and
    behaviour baselines, marked flows as encrypted, and changed the model's inputs."""
    n, seen = api.server.ngfw(), []
    n.audit_benign_rate = 1.0       # so that every flow is also written to the audit log
    real = n.engine.observe
    n.engine.observe = lambda df: seen.append(real(df)) or seen[-1]
    full = {"src_ip": "10.10.1.5", "dst_ip": "10.20.0.1", "dst_port": 80, "user": "ann", "ts": 1000.0, "outcome": "established",
            "features": {**BASE, "fwd_bytes": 900, "bwd_bytes": 4000, "is_encrypted": 0}}
    sparse = {"src_ip": "10.10.1.6", "dst_ip": "10.20.0.1", "dst_port": 80, "user": "bob", "ts": 1000.0,
              "features": {"proto_tcp": 1, "fwd_pkts": 5, "fwd_bytes": 1000}}
    minimal = {"src_ip": "10.10.1.7", "dst_ip": "10.20.0.1", "dst_port": 80, "user": "cat", "ts": 1000.0, "features": {}}
    together = api.post("/api/v1/flows", json=[full, sparse, minimal], headers=api.tok["collector"])
    json.loads(together.text, parse_constant=lambda c: pytest.fail(f"{c} is not valid JSON"))
    n.engine.builder = F.FeatureBuilder()
    for f in (full, sparse, minimal):
        api.post("/api/v1/flows", json=[f], headers=api.tok["collector"])
    np.testing.assert_allclose(seen[0], np.concatenate(seen[1:4]))      # batching must not change the inputs
    assert [e["encrypted"] for e in together.json()] == [False] * 3
    for user in ("ann", "bob", "cat"):
        p = n.ueba.profile(user)
        assert np.isfinite([p.bytes_mean, p.bytes_var, p.risk]).all()
    json.dumps(list(n.events), allow_nan=False)
    with api.websocket_connect("/ws/events", headers=api.tok["viewer"]) as ws:
        json.loads(ws.receive_text(), parse_constant=lambda c: pytest.fail(f"{c} is not valid JSON"))
    with open(api.server.AUDIT) as log:
        lines = log.readlines()
    assert len(lines) >= 6
    for line in lines:
        json.loads(line, parse_constant=lambda c: pytest.fail(f"{c} is not valid JSON"))


def test_blocked_and_trusted_flows_still_count_as_context(api):
    from ngfw.firewall.enforcer import Rule
    n = api.server.ngfw()
    n.fw.add(Rule("BLOCK", src_ip="203.0.113.5"))
    body = [{"src_ip": "203.0.113.5", "dst_ip": "10.20.0.1", "dst_port": 80 + i, "outcome": "refused",
             "features": {"proto_tcp": 1, "fwd_pkts": 1}} for i in range(3)]
    api.post("/api/v1/flows", json=body, headers=api.tok["collector"])
    assert len(n.engine.builder._src["203.0.113.5"]) == 3


# ------------------------------------------------------------------ the model
def test_only_trained_attacks_are_ever_reported(engine):
    """It must not claim attacks it has never seen, such as malware or data theft."""
    assert set(engine.trained_classes) == {"BENIGN", "DOS", "PORTSCAN", "BRUTEFORCE", "DNS_TUNNEL"}
    rng = np.random.default_rng(0)
    rows = [flow(i, src_ip=f"10.0.0.{i % 5}", dst_port=int(rng.integers(1, 65535)), outcome=str(rng.choice(F.OUTCOMES)),
                 **{k: float(rng.lognormal(3, 3)) for k in BASE if k != "proto_tcp"}) for i in range(500)]
    for d in engine.predict(pd.DataFrame(rows)):
        assert d.label in engine.trained_classes and not d.is_anomaly
        assert all(v == 0 for c, v in d.probs.items() if c not in engine.trained_classes)
        assert abs(sum(d.probs.values()) - 1) < 0.01
        assert (d.label != "BENIGN") == (d.threat_score >= engine.threshold)


def test_results_are_repeatable_and_do_not_depend_on_batching(engine):
    rows = [flow(i, dst_port=80 + i % 3, outcome=("established", "refused")[i % 2]) for i in range(60)]

    def scores(size):
        engine.builder = F.FeatureBuilder()
        return [d.threat_score for i in range(0, 60, size) for d in engine.predict(pd.DataFrame(rows[i:i + size]))]
    np.testing.assert_allclose(scores(60), scores(1), atol=1e-9)
    np.testing.assert_allclose(scores(7), scores(60), atol=1e-9)


def test_explanations_are_real_and_finite(engine):
    X = engine.observe(pd.DataFrame([flow(i, dst_port=1000 + i, outcome="refused") for i in range(80)]))
    x = engine.explain_row(X[-1], "PORTSCAN")
    assert len(x["factors"]) == 5 and all(np.isfinite(f["contribution"]) and f["feature"] in F.FEATURES for f in x["factors"])
    assert x["rationale"].startswith("Flagged as PORTSCAN") and json.dumps(x)


@pytest.mark.parametrize("change", ["edit", "extra", "missing", "manifest"])
def test_an_altered_model_is_refused_before_unpickling(tmp_path, change, monkeypatch):
    p = str(tmp_path / "m")
    shutil.copytree(MODEL, p)
    f = os.path.join(p, "flow_model.joblib")
    if change == "edit":
        with open(f, "r+b") as h:
            h.seek(200)
            h.write(b"\x00\x01")
    elif change == "extra":
        shutil.copy(f, os.path.join(p, "more.joblib"))
    elif change == "missing":
        os.unlink(f)
    else:
        os.unlink(os.path.join(p, "MANIFEST.json"))
    monkeypatch.setattr("ngfw.models.flow_engine.joblib.load", lambda *a: pytest.fail("unpickled an altered model"))
    with pytest.raises(ModelIntegrityError):
        FlowEngine.load(p)


def test_a_model_for_other_features_is_refused(monkeypatch):
    monkeypatch.setattr("ngfw.models.flow_engine.VERSION", "flow-v9")
    with pytest.raises(ValueError, match="retrain"):
        FlowEngine.load(MODEL)


def test_which_model_is_used(monkeypatch):
    for k in ("NGFW_MODEL_DIR", "NGFW_DETECTOR", "SIM_AUTOSTART"):
        monkeypatch.delenv(k, raising=False)
    assert bundled_model().endswith("flow_model") and load_engine(bundled_model()).kind == "flow"
    monkeypatch.setenv("SIM_AUTOSTART", "1")
    assert bundled_model().endswith("/model")
    monkeypatch.setenv("NGFW_DETECTOR", "flow")
    assert bundled_model().endswith("flow_model")
    monkeypatch.setenv("NGFW_DETECTOR", "best")
    with pytest.raises(ValueError):
        bundled_model()


def test_the_simulator_cannot_run_with_the_flow_model(api):
    assert api.server.ngfw().flow_model
    assert api.post("/api/v1/simulator/start", headers=api.tok["root"]).status_code == 409


def test_ai_verdicts_do_not_block_or_end_sessions_by_default(api, monkeypatch):
    """Even a certain, wrong verdict in the most permissive mode."""
    n = api.server.ngfw()
    n.safety.mode = "autonomous"
    monkeypatch.setattr(n.engine, "score_matrix", lambda X: (
        np.tile(np.eye(len(ATTACK_CLASSES))[1], (len(X), 1)), np.full(len(X), 0.9999)))
    body = [{"src_ip": f"10.10.1.{i}", "dst_ip": "10.20.0.1", "dst_port": 443, "user": "ann", "outcome": "established",
             "features": {**BASE, "fwd_bytes": 900, "bwd_bytes": 4000}} for i in range(1, 30)]
    evs = api.post("/api/v1/flows", json=body, headers=api.tok["collector"]).json()
    assert {e["label"] for e in evs} == {"DOS"}
    assert n.fw.list() == []
    assert {e.get("enforcement") for e in evs} <= {"awaiting_approval", "suppressed", None}
    assert n.ueba.profile("ann").threat == 0


def test_an_audited_decision_can_be_reproduced(api):
    n = api.server.ngfw()
    n.audit_benign_rate = 1.0
    n.protect.cfg.enabled = False           # so that the model decides
    body = [{"src_ip": "198.51.100.4", "dst_ip": "10.20.0.1", "dst_port": 2000 + i, "outcome": "refused",
             "features": {"proto_tcp": 1, "fwd_pkts": 1, "bwd_pkts": 1, "rst_cnt": 1}} for i in range(120)]
    api.post("/api/v1/flows", json=body, headers=api.tok["collector"])
    rows = [r["record"] for r in n.audit._iter() if r["record"].get("type") == "flow"]
    assert len(rows) == 120 and {r["model_version"] for r in rows} == {n.engine.manifest["model_version"]}
    flagged = [r for r in rows if r["label"] != "BENIGN"]
    assert flagged
    for r in flagged[-5:]:
        x = np.array([[r["model_inputs"][f] for f in F.FEATURES]], np.float32)
        assert n.engine.score_matrix(x)[1][0] == pytest.approx(r["threat_score"], abs=0.02)
        assert r["model_threshold"] == n.engine.threshold and r["enforcement"] and r["explanation"]["factors"]


# ------------------------------------------------------------------ the recorded evidence
def test_the_shipped_model_matches_the_recorded_experiment(shipped):
    with open(os.path.join(ROOT, "artifacts", "experiments", "round-2", "results.json")) as f:
        res = json.load(f)
    assert res["saved_model"] == shipped.manifest["model_version"]
    assert res["selection"]["chosen"] == shipped.name
    assert res["calibration"]["threshold"] == pytest.approx(shipped.threshold)
    caps = {k: set(v["captures"]) for k, v in res["splits"].items()}
    names = sorted(caps)
    assert all(not caps[a] & caps[b] for a in names for b in names if a < b)
    assert all(c.startswith("r2test-") for c in caps["test"])       # the round 1 test data was not reused
    with open(os.path.join(ROOT, "artifacts", "experiments", "round-1", "results.json")) as f:
        assert json.load(f)["saved_model"] != shipped.manifest["model_version"]      # never ship round 1's


def test_the_model_report_includes_the_hard_cases(shipped):
    for k in ("test", "test_mixed", "test_cold", "external_test", "external_test_cold"):
        assert shipped.metrics[k]["false_positive_rate"] is not None, k
