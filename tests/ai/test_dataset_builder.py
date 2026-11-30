"""Labels, splits and leakage checks for the capture dataset."""
import json
import os

import numpy as np
import pytest

from ngfw.data import capture_dataset as cd
from ngfw.data.schema import CLASS_TO_ID

scapy = pytest.importorskip("scapy.all")
USER, ATTACKER, OTHER, SERVER = "10.71.0.10", "10.72.0.10", "10.72.0.99", "10.73.0.10"


def capture(path, seed, t0=1000.0):
    pk, t = [], t0
    for n, src in enumerate([USER] * 4 + [ATTACKER] * 4 + [OTHER]):
        for size in range(1 + (n + seed) % 3):
            p = (scapy.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / scapy.IP(src=src, dst=SERVER) /
                 scapy.UDP(sport=4000 + n, dport=53) / (b"x" * (10 + size + seed)))
            p.time = t = t + 0.01
            pk.append(p)
    scapy.wrpcap(str(path), pk)


def manifest(path, sid, split, held_out=False, **kw):
    path.write_text(json.dumps({
        "session": sid, "split": split, "network": {}, "benign_sources": [USER], "attack_sources": [ATTACKER, OTHER],
        "attacks": [{"tool": "t", "label": "DOS", "held_out": held_out, "src_ip": ATTACKER, "start": 999, "end": 2000}],
        **kw}))


@pytest.fixture(autouse=True)
def one_way_udp_is_fine_here(monkeypatch):
    real = cd.rows
    monkeypatch.setattr(cd, "rows", lambda *a: {**real(*a), "benign_outcomes": {}})


def lab(tmp, *sessions):
    d = tmp / "lab"
    d.mkdir()
    for i, (sid, split) in enumerate(sessions):
        capture(d / f"{sid}.pcap", i + 1)
        manifest(d / f"{sid}.json", sid, split)
    return d


def test_labels_come_from_the_manifest_and_unknown_traffic_is_left_out(tmp_path):
    d = lab(tmp_path, ("a", "train"), ("b", "test"))
    m = cd.build(str(d), [], str(tmp_path / "out"))
    assert [c["unlabelled_flows_left_out"] for c in m["captures"]] == [1, 1]        # OTHER has no attack entry
    data, _ = cd.load(str(tmp_path / "out"))
    t = data["test"]
    assert set(t["src"][t["y"] == 0]) == {USER} and set(t["src"][t["y"] == CLASS_TO_ID["DOS"]]) == {ATTACKER}
    assert OTHER not in t["src"]


def test_building_twice_gives_the_same_dataset(tmp_path):
    d = lab(tmp_path, ("a", "train"), ("b", "test"))
    ids = []
    for n in ("one", "two"):
        cd.build(str(d), [], str(tmp_path / n))
        data, _ = cd.load(str(tmp_path / n))
        ids.append({k: v["X"].tobytes() + v["y"].tobytes() for k, v in data.items()})
    assert ids[0] == ids[1]


def test_training_duplicates_go_and_later_copies_are_marked(tmp_path):
    d = lab(tmp_path, ("a", "train"), ("b", "test"))
    m = cd.build(str(d), [], str(tmp_path / "out"))
    data, _ = cd.load(str(tmp_path / "out"))
    tr, te = data["train"], data["test"]
    rows = {(np.round(x, 4).tobytes(), y) for x, y in zip(tr["X"], tr["y"])}
    assert len(rows) == len(tr["y"])
    train_x = {np.round(x, 4).tobytes() for x in tr["X"]}
    assert te["seen_in_train"].tolist() == [np.round(x, 4).tobytes() in train_x for x in te["X"]]
    assert m["splits"]["test"]["duplicates_removed"] == 0


def test_mistakes_that_would_ruin_an_evaluation_are_refused(tmp_path):
    d = lab(tmp_path, ("a", "train"))
    out = str(tmp_path / "out")
    cases = {"same file": [("copy", str(d / "a.pcap"), "test")], "unknown split": [("x", str(d / "a.pcap"), "dev")]}
    for match, benign in cases.items():
        with pytest.raises(cd.DatasetError, match=match):
            cd.build(str(d), benign, out)
    manifest(d / "a.json", "a", "train", held_out=True)
    with pytest.raises(cd.DatasetError, match="held-out"):
        cd.build(str(d), [], out)
    manifest(d / "a.json", "a", "train", attack_sources=[USER, ATTACKER])
    with pytest.raises(cd.DatasetError, match="both benign and an attacker"):
        cd.build(str(d), [], out)
    manifest(d / "a.json", "a", "train", attacks=[
        {"tool": t, "label": "DOS", "held_out": False, "src_ip": ip, "start": 999, "end": 2000}
        for t, ip in (("t", ATTACKER), ("ghost", "10.72.0.50"))])
    with pytest.raises(cd.DatasetError, match="ghost"):
        cd.build(str(d), [], out)
    assert not os.path.exists(out)


def test_datasets_are_never_overwritten_and_changes_are_detected(tmp_path):
    d, out = lab(tmp_path, ("a", "train"), ("b", "test")), str(tmp_path / "out")
    cd.build(str(d), [], out)
    with pytest.raises(cd.DatasetError, match="never overwritten"):
        cd.build(str(d), [], out)
    with open(os.path.join(out, "test.npz"), "ab") as f:
        f.write(b"x")
    with pytest.raises(cd.DatasetError, match="does not match"):
        cd.load(out)


def test_unanswered_normal_udp_stops_the_build(tmp_path, monkeypatch):
    """A lab fault once split conversations into one-way flows without any error."""
    real = cd.rows
    monkeypatch.setattr(cd, "rows", lambda *a: {**real(*a), "benign_outcomes": {"one_way": 5, "answered": 10}})
    with pytest.raises(cd.DatasetError, match="never answered"):
        cd.build(str(lab(tmp_path, ("a", "train"))), [], str(tmp_path / "out"))


def test_thresholds_respect_the_false_alarm_limit():
    from scripts.ai_experiments import threshold_at
    rng = np.random.default_rng(0)
    for scores in (rng.random(1000), np.zeros(50), np.r_[np.zeros(990), np.ones(10)], np.round(rng.random(5000), 1)):
        for limit in (0.0, 0.005, 0.01, 0.2):
            assert (scores >= threshold_at(scores, limit)).mean() <= limit
