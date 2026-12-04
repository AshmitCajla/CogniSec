"""Objective demo: what flow-metadata analysis achieves on encrypted traffic, without decryption.

    python -m scripts.objective_encrypted --lab ~/Desktop/Capstone/CogniSecure-datasets/lab-v2 \
        --model artifacts/flow_model --check-data ~/Desktop/Capstone/CogniSecure-datasets/built/round-4 \
        --benign-pcap ~/Desktop/Capstone/CogniSecure-datasets/ctu-normal-27/2017_04_30-normal.pcap \
        --out artifacts/experiments/objectives/encrypted.json

Replays each lab session that the shipped model never trained or calibrated on (r2test-*, r3test-*,
r4test-*), through the production extractor and FeatureBuilder in live order (the "normal" view: each
attacker has its own address), labels flows from the session manifest, and keeps the flows to encrypted
service ports:

* TCP 443 (HTTPS, nginx with TLS), UDP 443 (QUIC, aioquic), TCP 22 (SSH).

It then scores them with the shipped model at its own threshold. The model reads only sizes, counts,
timings, TCP flags, outcome and per-source context: no payload, no handshake fields. TLS ClientHello
fields that the offline extractor parses for investigation are counted, but they are not model inputs.

For r4test-* the rebuilt rows are checked against the published round 4 dataset (same features, same order).
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402

from ngfw.capture.pcap_flows import extract  # noqa: E402
from ngfw.data.capture_dataset import IDLE_S, label_for, sha256  # noqa: E402
from ngfw.data.features import FeatureBuilder, transform  # noqa: E402

SESSIONS = ("r2test-", "r3test-", "r4test-")
SERVICES = {("tcp", 443): "TLS (HTTPS) tcp/443", ("udp", 443): "QUIC udp/443", ("tcp", 22): "SSH tcp/22"}


def session_rows(path: str) -> dict:
    if path.endswith(".pcap"):          # a public benign capture: every flow is normal
        name, pcap = os.path.basename(os.path.dirname(path)), path
        m = {"session": name, "benign_sources": None}
    else:
        with open(path) as f:
            m = json.load(f)
        pcap = path[:-5] + ".pcap"
    flows = extract(pcap, idle_timeout_s=IDLE_S, as_reported=True)
    b = FeatureBuilder()
    xs = [b.build(f["src_ip"], f["dst_ip"], f["dst_port"], f["ts"], f["features"], f["outcome"], f["dns_query"])
          for f in flows]
    labeller = (lambda f: ("BENIGN", "normal")) if m["benign_sources"] is None else (lambda f: label_for(f, m))
    keep = [(f, x, lab) for f, x in zip(flows, xs) if (lab := labeller(f)) is not None]
    proto = ["udp" if float(f["features"].get("proto_udp", 0)) > 0 else "tcp" for f, _, _ in keep]
    return {"session": m["session"], "pcap_sha256": sha256(pcap),
            "X": transform([x for _, x, _ in keep]) if keep else np.zeros((0, 0), np.float32),
            "label": [lab[0] for _, _, lab in keep], "tool": [lab[1] for _, _, lab in keep],
            "port": [int(f["dst_port"] or 0) for f, _, _ in keep], "proto": proto,
            "tls_hello": [bool(f.get("tls")) for f, _, _ in keep],
            "outcome": [f["outcome"] for f, _, _ in keep]}


def rate(k: int, n: int) -> dict:
    from scripts.ai_experiments import wilson
    return {"alerts": k, "flows": n, "rate": (k / n) if n else None, "interval_95_wilson": wilson(k, n) if n else None}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--lab", required=True)
    ap.add_argument("--model", default="artifacts/flow_model")
    ap.add_argument("--check-data", help="built round 4 dataset, to check the rebuilt r4test rows against")
    ap.add_argument("--out", required=True)
    ap.add_argument("--benign-pcap", help="a public benign capture (CTU-Normal-27), reported separately")
    ap.add_argument("--workers", type=int, default=4)
    a = ap.parse_args()
    from ngfw.models.flow_engine import FlowEngine
    eng = FlowEngine.load(a.model)
    paths = sorted(p for p in glob.glob(os.path.join(os.path.expanduser(a.lab), "*.json"))
                   if os.path.basename(p).startswith(SESSIONS))
    if a.benign_pcap:
        paths.append(os.path.expanduser(a.benign_pcap))
    with ProcessPoolExecutor(a.workers) as ex:
        sessions = list(ex.map(session_rows, paths))
    public = [s for s in sessions if not s["session"].startswith(SESSIONS)]
    sessions = [s for s in sessions if s["session"].startswith(SESSIONS)]

    check = None
    if a.check_data:
        z = np.load(os.path.join(os.path.expanduser(a.check_data), "test.npz"))
        normal = z["view"] == "normal"
        check = {"sessions": 0, "rows_equal": True}
        for s in sessions:
            if not s["session"].startswith("r4test-"):
                continue
            ref = z["X"][normal & (z["capture"] == s["session"])]
            same = ref.shape == s["X"].shape and np.allclose(ref, s["X"], atol=1e-5)
            check["sessions"] += 1
            check["rows_equal"] &= bool(same)
        if public:
            z = np.load(os.path.join(os.path.expanduser(a.check_data), "external_test.npz"))
            ref = z["X"][z["view"] == "normal"]
            check["public_capture_rows_equal"] = bool(ref.shape == public[0]["X"].shape
                                                      and np.allclose(ref, public[0]["X"], atol=1e-5))
        assert check["rows_equal"], "rebuilt rows differ from the round 4 dataset"

    groups: dict = defaultdict(lambda: {"benign": [0, 0], "attack": defaultdict(lambda: [0, 0])})
    all_benign = [0, 0]
    hello = Counter()
    benign_outcomes: dict = defaultdict(Counter)
    for s in sessions:
        if not len(s["label"]):
            continue
        alert = eng.score_matrix(s["X"])[1] >= eng.threshold
        for i, (lab, tool, port, proto) in enumerate(zip(s["label"], s["tool"], s["port"], s["proto"])):
            svc = SERVICES.get((proto, port))
            if lab == "BENIGN":
                all_benign[0] += int(alert[i])
                all_benign[1] += 1
            if svc is None:
                continue
            g = groups[svc]
            if svc.startswith("TLS"):
                hello[(lab == "BENIGN", s["tls_hello"][i])] += 1
            if lab == "BENIGN":
                g["benign"][0] += int(alert[i])
                g["benign"][1] += 1
                benign_outcomes[svc][s["outcome"][i]] += 1
            else:
                g["attack"][tool][0] += int(alert[i])
                g["attack"][tool][1] += 1

    res = {"model_version": eng.manifest["model_version"], "threshold": eng.threshold,
           "sessions": [s["session"] for s in sessions],
           "session_pcap_sha256": {s["session"]: s["pcap_sha256"] for s in sessions},
           "view": "normal (each attacker has its own address), live order, idle timeout %.0f s" % IDLE_S,
           "check_against_round4_dataset": check,
           "all_benign_flows_any_port": rate(*all_benign), "services": {}}
    enc_b, enc_a = [0, 0], [0, 0]
    for svc, g in sorted(groups.items()):
        attacks = {t: rate(*v) for t, v in sorted(g["attack"].items())}
        res["services"][svc] = {"benign": rate(*g["benign"]), "benign_outcomes": dict(benign_outcomes[svc]),
                                "attacks_by_tool": attacks}
        enc_b = [enc_b[0] + g["benign"][0], enc_b[1] + g["benign"][1]]
        for v in g["attack"].values():
            enc_a = [enc_a[0] + v[0], enc_a[1] + v[1]]
    res["encrypted_benign_false_alarms"] = rate(*enc_b)
    res["encrypted_attack_recall_flows"] = rate(*enc_a)
    res["tls_clienthello_parsed_on_tcp443"] = {"benign_with_hello": hello[(True, True)],
                                               "benign_without_hello": hello[(True, False)],
                                               "attack_with_hello": hello[(False, True)],
                                               "attack_without_hello": hello[(False, False)],
                                               "note": "parsed offline for investigation; not a model input"}
    for s in public:
        alert = eng.score_matrix(s["X"])[1] >= eng.threshold
        by: dict = defaultdict(lambda: [0, 0])
        hellos = Counter()
        for i, (port, proto) in enumerate(zip(s["port"], s["proto"])):
            svc = SERVICES.get((proto, port), "other ports")
            by[svc][0] += int(alert[i])
            by[svc][1] += 1
            if svc.startswith("TLS"):
                hellos[s["tls_hello"][i]] += 1
        res.setdefault("public_benign_capture", {})[s["session"]] = {
            "pcap_sha256": s["pcap_sha256"], "by_service": {k: rate(*v) for k, v in sorted(by.items())},
            "tls_clienthello_parsed_on_tcp443": {"with": hellos[True], "without": hellos[False]}}
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w") as f:
        json.dump(res, f, indent=1, default=float)
    print(json.dumps({k: res[k] for k in ("encrypted_benign_false_alarms", "encrypted_attack_recall_flows",
                                           "all_benign_flows_any_port", "check_against_round4_dataset")}, indent=1))
    print(json.dumps(res.get("public_benign_capture"), indent=1))
    for svc, g in res["services"].items():
        print(svc, "benign", g["benign"]["alerts"], "/", g["benign"]["flows"])
        for t, v in g["attacks_by_tool"].items():
            print("   ", t, v["alerts"], "/", v["flows"])


if __name__ == "__main__":
    main()
