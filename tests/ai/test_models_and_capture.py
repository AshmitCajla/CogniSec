"""Model integrity, and live features that match what the model was trained on."""
import os
import shutil

import numpy as np
import pytest

from ngfw.models.engine import DetectionEngine
from ngfw.models.integrity import ModelIntegrityError, manifest_digest, verify_model, write_manifest

MODEL = os.path.join(os.path.dirname(__file__), "..", "..", "artifacts", "model")


@pytest.fixture
def model(tmp_path):
    return shutil.copytree(MODEL, tmp_path / "m")


def test_shipped_model_matches_its_manifest():
    assert verify_model(MODEL)["model_version"]


@pytest.mark.parametrize("attack", ["alter", "remove", "add", "no_manifest", "bad_manifest"])
def test_tampered_model_is_refused_before_unpickling(model, attack, monkeypatch):
    import joblib
    monkeypatch.setattr(joblib, "load", lambda *a, **k: pytest.fail("unpickled before verification"))
    target = model / "ensemble.joblib"
    if attack == "alter":
        target.write_bytes(target.read_bytes() + b"x")
    elif attack == "remove":
        (model / "cnn.pt").unlink()
    elif attack == "add":
        (model / "extra.joblib").write_bytes(b"x")
    elif attack == "no_manifest":
        (model / "MANIFEST.json").unlink()
    else:
        (model / "MANIFEST.json").write_text("{}")
    with pytest.raises(ModelIntegrityError):
        DetectionEngine.load(str(model))


def test_pinned_digest_catches_files_and_manifest_replaced_together(model, monkeypatch):
    monkeypatch.setenv("NGFW_MODEL_DIGEST", manifest_digest(str(model)))
    verify_model(str(model))
    (model / "ensemble.joblib").write_bytes(b"malicious")
    write_manifest(str(model))
    with pytest.raises(ModelIntegrityError, match="NGFW_MODEL_DIGEST"):
        verify_model(str(model))


def test_schema_mismatch_is_refused(model, monkeypatch):
    monkeypatch.setattr("ngfw.models.integrity.schema_digest", lambda: "different")
    with pytest.raises(ModelIntegrityError, match="schema"):
        verify_model(str(model))


def test_extreme_and_missing_features_give_finite_results():
    import pandas as pd
    eng = DetectionEngine.load(MODEL)
    rows = [{}, {"fwd_pkts": 1e300}, {"fwd_bytes": -1e300}, {"iat_mean_ms": float("nan")},
            {"bytes_per_s": float("inf")}]
    for d in eng.predict(pd.DataFrame([{"src_ip": "1.1.1.1", "dst_ip": "2.2.2.2", **r} for r in rows])):
        assert np.isfinite([d.confidence, d.threat_score, d.anomaly_score]).all()
        assert 0 <= d.confidence <= 1 and abs(sum(d.probs.values()) - 1) < 0.01


def test_concurrent_inference_matches_serial():
    from concurrent.futures import ThreadPoolExecutor

    from ngfw.data.synthetic import TrafficGenerator
    eng = DetectionEngine.load(MODEL)
    df, S = TrafficGenerator(seed=5).dataset(100)

    def run(_):
        return [(d.label, round(d.confidence, 5)) for d in eng.predict(df, S)]
    want = run(0)
    with ThreadPoolExecutor(8) as ex:
        assert all(r == want for r in ex.map(run, range(16)))


def test_flow_tracker_provides_window_and_sequence():
    from ngfw.dataplane.flowtracker import MAX_PACKETS, FlowTracker, Packet
    t = FlowTracker()
    t.observe(Packet(1.0, "a", "b", 1, 80, "tcp", 60, syn=True, window=64240))
    t.observe(Packet(1.01, "b", "a", 80, 1, "tcp", 1500, ack=True))
    _, f = t.observe(Packet(1.02, "a", "b", 1, 80, "tcp", 40, rst=True))
    assert f["features"]["init_win_fwd"] == 64240
    assert f["packet_sizes"] == [60.0, -1500.0, 40.0] and len(f["packet_iats_ms"]) == 3
    done = [t.observe(Packet(2 + i / 1e3, "a", "b", 2, 53, "udp", 60))[1] for i in range(MAX_PACKETS)]
    assert sum(d is not None for d in done) == 1            # a long flow is segmented, not unbounded


def test_missed_syn_does_not_make_the_server_the_source():
    from ngfw.dataplane.flowtracker import FlowTracker, Packet
    t = FlowTracker()
    new, _ = t.observe(Packet(1.0, "server", "client", 80, 5000, "tcp", 60, syn=True, ack=True))
    assert not new                                  # a reply is not a connection attempt by the server
    t.observe(Packet(1.01, "client", "server", 5000, 80, "tcp", 52, ack=True))
    _, f = t.observe(Packet(1.02, "client", "server", 5000, 80, "tcp", 40, rst=True))
    assert (f["src_ip"], f["dst_ip"], f["dst_port"]) == ("client", "server", 80)
    assert f["packet_sizes"] == [-60.0, 52.0, 40.0]


@pytest.mark.parametrize("iface", ["-w", "eth0;id", "a b", "$(id)", ""])
def test_capture_interface_cannot_inject_options(iface):
    from ngfw.capture.live import command
    with pytest.raises(SystemExit):
        command(iface, "")
    cmd = command("eth0", "-z /bin/sh")
    assert cmd.index("--") < cmd.index("-z")        # filter text can never become a tcpdump option


def test_pcap_ipv4_ipv6_sizes_port_reuse_and_malformed(tmp_path):
    scapy = pytest.importorskip("scapy.all")
    from ngfw.capture.pcap_flows import extract
    def E():        # explicit addresses: otherwise scapy sends ARP on a real interface
        return scapy.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    IP, V6, T, U, Raw = (scapy.IP, scapy.IPv6, scapy.TCP, scapy.UDP, scapy.Raw)
    pk = [E() / IP(src="10.0.0.1", dst="10.0.0.2") / T(sport=999, dport=80, flags="S", window=29200),
          E() / V6(src="fd00::1", dst="fd00::2") / U(sport=5, dport=53) / Raw(b"x" * 10),
          E() / IP(src="10.0.0.1", dst="10.0.0.2") / T(sport=999, dport=80) / Raw(b"y" * 100),
          E() / scapy.ARP(), E() / Raw(b"\x00" * 20)]
    for p, t in zip(pk, (1, 2, 500, 501, 502)):             # the third reuses the port after the idle timeout
        p.time = t
    path = str(tmp_path / "t.pcap")
    scapy.wrpcap(path, pk)
    flows = extract(path)
    assert [(f["src_ip"], f["packet_sizes"]) for f in flows] == [
        ("10.0.0.1", [40.0]), ("fd00::1", [58.0]), ("10.0.0.1", [140.0])]
    assert flows[0]["features"]["init_win_fwd"] == 29200
    with open(path, "ab") as f:                             # capture cut off partway through a packet
        f.write(b"\x01\x02\x03")
    assert len(extract(path)) == 3


def test_failed_bus_batch_is_kept_not_lost():
    from ngfw.state.bus import RedisStreamBus

    class Stop(BaseException):
        pass

    class FakeRedis:
        acked, kept = [], []
        polls = 0

        def xreadgroup(self, *a, **k):
            self.polls += 1
            if self.polls > 1:
                raise Stop
            return [("s", [("1-0", {"d": '{"a": 1}'})])]

        def xadd(self, name, body, **k):
            self.kept.append((name, body["d"]))

        def xack(self, s, g, *ids):
            self.acked += ids
    bus = RedisStreamBus.__new__(RedisStreamBus)
    bus.r, bus.stream, bus.group, bus.consumer = FakeRedis(), "flows", "g", "c"

    def boom(_):
        raise ValueError("bad batch")
    with pytest.raises(Stop):
        bus.consume(boom)
    assert bus.r.kept == [("flows:failed", '{"a": 1}')] and bus.r.acked == ["1-0"]
