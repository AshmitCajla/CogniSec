"""Encrypted-traffic evaluation: the plan in docs/EXPERIMENTAL_METHODOLOGY.md, "Encrypted traffic".

    python3 scripts/encrypted_eval.py extract   # captures -> flows with TLS/QUIC metadata (cached)
    python3 scripts/encrypted_eval.py evaluate  # fit on train, calibrate, score test once -> results

Data (outside the repository, as for the other rounds): ``$CS_DATA`` (default
``../CogniSecure-datasets``) holds ``lab-enc/`` (sessions from ``scripts/traffic_sessions.py --encrypted``)
and the CTU-Normal-20 and -27 captures. Results go to ``artifacts/experiments/encrypted/``.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import glob
import gzip
import json
import math
import os
import random
import subprocess
import sys
import time
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from ngfw.capture.pcap_flows import extract as pcap_extract  # noqa: E402
from ngfw.data.capture_dataset import IDLE_S, label_for  # noqa: E402
from ngfw.models import encrypted as enc  # noqa: E402

DATA = os.environ.get("CS_DATA", os.path.join(ROOT, "..", "CogniSecure-datasets"))
LAB = os.path.join(DATA, "lab-enc")
CACHE = os.path.join(DATA, "built", "encrypted")
CTU = {"ctu20": os.path.join(DATA, "ctu-normal-20", "2017-04-30_win-normal.pcap"),
       "ctu27": os.path.join(DATA, "ctu-normal-27", "2017_04_30-normal.pcap")}
OUT = os.path.join(ROOT, "artifacts", "experiments", "encrypted")
PREVALENCE = 0.001
CTU20_TRAIN_SHARE = 0.7      # CTU-20: first 70% of its time fits the model, the rest calibrates
WARMUP_SHARE = 0.25          # CTU-27 warm-up view: the first 25% of its time joins the fingerprint baseline
GROUND = {"ENC_C2": "C2", "ENC_EXFIL": "EXFILTRATION", "ENC_TOOL": "UNKNOWN_CLIENT"}
KEEP = ("fwd_data_bytes", "bwd_data_bytes", "fwd_pkts", "bwd_pkts", "duration_ms", "iat_mean_ms", "iat_max_ms")


# ------------------------------------------------------------------ extract
def _extract_one(args: tuple[str, str, str | None]) -> dict:
    name, pcap, manifest_path = args
    manifest = json.load(open(manifest_path)) if manifest_path else None
    t0 = time.time()
    flows = pcap_extract(pcap, idle_timeout_s=IDLE_S, as_reported=False, encrypted_meta=True)
    out, stats = [], Counter()
    for f in flows:
        e = f.get("encrypted")
        stats["flows"] += 1
        on443 = f["dst_port"] == 443
        if e is None:
            if on443:
                stats[f"port443_{'udp' if f['features']['proto_udp'] else 'tcp'}_no_metadata"] += 1
            continue
        stats[f"encrypted_{e['kind']}"] += 1
        if e["kind"] == "tls":
            stats["tls_hello_complete" if e.get("ja4") else "tls_hello_missing_or_cut"] += 1
            stats["tls_ech"] += bool(e.get("ech"))
            stats["tls13"] += bool(e.get("tls13"))
        lab = label_for(f, manifest) if manifest else ("BENIGN", "normal")
        if lab is None:
            stats["unlabelled"] += 1
        out.append({"src_ip": f["src_ip"], "dst_ip": f["dst_ip"], "dst_port": f["dst_port"], "ts": f["ts"],
                    "outcome": f["outcome"], "features": {k: f["features"][k] for k in KEEP},
                    "packet_sizes": f["packet_sizes"][:enc.SEQ], "encrypted": e,
                    "label": lab[0] if lab else None, "tool": lab[1] if lab else None})
    out.sort(key=lambda r: r["ts"])
    os.makedirs(CACHE, exist_ok=True)
    with gzip.open(os.path.join(CACHE, f"{name}.json.gz"), "wt") as fh:
        json.dump({"name": name, "pcap": os.path.basename(pcap), "stats": stats, "flows": out,
                   "seconds": round(time.time() - t0, 1)}, fh)
    return {"name": name, **stats}


def sources() -> list[tuple[str, str, str | None]]:
    out = [(n, p, None) for n, p in CTU.items()]
    for pcap in sorted(glob.glob(os.path.join(LAB, "enc-*.pcap"))):
        name = os.path.basename(pcap)[:-5]
        if "trial" in name:
            continue                    # trial sessions only check that the tools run: never scored
        out.append((name, pcap, pcap[:-5] + ".json"))
    return out


def load(name: str) -> dict:
    with gzip.open(os.path.join(CACHE, f"{name}.json.gz"), "rt") as fh:
        return json.load(fh)


# ------------------------------------------------------------------ metrics
def wilson(k: int, n: int, z: float = 1.96) -> list[float]:
    if n == 0:
        return [0.0, 1.0]
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 6), round(min(1.0, c + h), 6)]


def precision_at(recall: float, fpr: float, p: float = PREVALENCE) -> float | None:
    den = recall * p + fpr * (1 - p)
    return round(recall * p / den, 4) if den > 0 else None


DETECTORS = ("fingerprint", "beacon", "volume", "anomaly")


def rates(flows: list[dict], verdicts: list[dict]) -> dict:
    """False alarms on normal flows, per detector and combined."""
    normal = [(f, v) for f, v in zip(flows, verdicts) if f["label"] == "BENIGN"]
    n = len(normal)
    out = {"normal_flows": n}
    for d in (*DETECTORS, "combined"):
        k = sum(1 for _, v in normal if (v["verdict"] == "anomalous" if d == "combined" else d in v["fired"]))
        out[d] = {"flagged": k, "fpr": round(k / n, 6) if n else None, "ci95": wilson(k, n)}
    out["fingerprint_new_network"] = sum(1 for _, v in normal if v["fingerprint"] == "new_network")
    out["fingerprint_new_client"] = sum(1 for _, v in normal if v["fingerprint"] == "new_client")
    return out


def detection(flows, verdicts, manifests) -> dict:
    """Recall per tool and label (flows), category agreement, and runs caught."""
    per_tool: dict = defaultdict(lambda: Counter())
    cats: dict = defaultdict(Counter)
    for f, v in zip(flows, verdicts):
        if f["label"] in (None, "BENIGN"):
            continue
        c = per_tool[f["tool"]]
        c["flows"] += 1
        c["label:" + f["label"]] = 1
        c["combined"] += v["verdict"] == "anomalous"
        for d in DETECTORS:
            c[d] += d in v["fired"]
        if v["verdict"] == "anomalous":
            cats[f["tool"]][v["category"]] += 1
    tools = {}
    for t, c in sorted(per_tool.items()):
        label = next(k[6:] for k in c if k.startswith("label:"))
        tools[t] = {"label": label, "flows": c["flows"],
                    **{d: round(c[d] / c["flows"], 4) for d in (*DETECTORS, "combined")},
                    "combined_ci95": wilson(c["combined"], c["flows"]),
                    "category_of_flagged": dict(cats[t]),
                    "category_correct": round(cats[t][GROUND[label]] / max(1, sum(cats[t].values())), 4)}
    runs = []
    for m, sflows, sverd in manifests:
        for r in m["attacks"]:
            mine = [(f, v) for f, v in zip(sflows, sverd) if f["tool"] == r["tool"] and f["label"] == r["label"]
                    and r["start"] - 2 <= f["ts"] <= r["end"] + 5 and f["src_ip"] == r["src_ip"]]
            hit = [f["ts"] for f, v in mine if v["verdict"] == "anomalous"]
            runs.append({"session": m["session"], "tool": r["tool"], "exit": r["exit"], "flows": len(mine),
                         "flagged": len(hit), "caught": bool(hit),
                         "seconds_to_first_alert": round(min(hit) - r["start"], 1) if hit else None})
    flows_all = sum(t["flows"] for t in tools.values())
    pooled = sum(round(t["combined"] * t["flows"]) for t in tools.values()) / max(1, flows_all)
    macro = sum(t["combined"] for t in tools.values()) / max(1, len(tools))
    by_label = defaultdict(list)
    for t in tools.values():
        by_label[t["label"]].append(t["combined"])
    return {"tools": tools, "recall_macro_over_tools": round(macro, 4), "recall_pooled_flows": round(pooled, 4),
            "recall_by_label_macro": {k: round(sum(v) / len(v), 4) for k, v in sorted(by_label.items())},
            "runs": runs, "runs_caught": f"{sum(r['caught'] for r in runs)}/{len(runs)}"}


# ------------------------------------------------------------------ evaluate
def shared_sources(flows: list[dict], manifest: dict, seed: int) -> dict:
    """Each attacker address is given to a normal user of the same IP version (a compromised computer)."""
    users = sorted({f["src_ip"] for f in flows if f["label"] == "BENIGN"})
    out = {}
    for i, src in enumerate(sorted({a["src_ip"] for a in manifest["attacks"]})):
        same = [u for u in users if (":" in u) == (":" in src)]
        if same:
            out[src] = same[(i + seed) % len(same)]
    return out


def evaluate() -> dict:
    names = [n for n, _, _ in sources()]
    data = {n: load(n) for n in names}
    train = [n for n in names if n.startswith("enc-train")]
    cal = [n for n in names if n.startswith("enc-cal")]
    test = [n for n in names if n.startswith("enc-test")]
    flows = {n: data[n]["flows"] for n in names}
    ctu20 = flows["ctu20"]
    t0, t1 = ctu20[0]["ts"], ctu20[-1]["ts"]
    cut = t0 + CTU20_TRAIN_SHARE * (t1 - t0)
    ctu20_fit = [f for f in ctu20 if f["ts"] < cut]
    ctu20_cal = [f for f in ctu20 if f["ts"] >= cut]
    lab_train = [f for n in train for f in flows[n] if f["label"] == "BENIGN"]
    lab_cal = [f for n in cal for f in flows[n] if f["label"] == "BENIGN"]

    baseline = enc.FingerprintBaseline().fit(lab_train + lab_cal + ctu20)
    model = enc.EncryptedAnomalyModel(seed=0).fit(lab_train + ctu20_fit)
    threshold = model.calibrate(lab_cal + ctu20_cal)
    analyzer = enc.EncryptedAnalyzer(baseline, model)
    res: dict = {"plan": "docs/EXPERIMENTAL_METHODOLOGY.md#encrypted-traffic",
                 "code_commit": subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], capture_output=True,
                                               text=True).stdout.strip(),
                 "data": {n: data[n]["stats"] for n in names},
                 "fit": {"lab_train_flows": len(lab_train), "ctu20_fit_flows": len(ctu20_fit),
                         "calibration_flows": len(lab_cal) + len(ctu20_cal), "anomaly_threshold": round(threshold, 6),
                         "baseline_fingerprints": len(baseline.network), "baseline_clients": len(baseline.clients)},
                 "constants": {k: getattr(enc, k) for k in ("MIN_CLIENT_FLOWS", "BEACON_WINDOW_S",
                               "BEACON_MIN_CONNECTIONS", "BEACON_MIN_GAP_S", "BEACON_MAX_SPREAD", "VOLUME_WINDOW_S",
                               "VOLUME_MIN_UP", "VOLUME_MIN_RATIO", "ANOMALY_FPR")}}

    # development data (in-sample): reported, never used to choose anything after the plan
    res["in_sample"] = {"lab_train": rates(lab_train, analyzer.analyze(lab_train)),
                        "lab_calibrate": rates(lab_cal, analyzer.analyze(lab_cal)),
                        "ctu20": rates(ctu20, analyzer.analyze(ctu20))}

    # CTU-27: not used for anything before this point
    c27 = flows["ctu27"]
    res["ctu27"] = {"network_baseline": rates(c27, analyzer.analyze(c27))}
    a, b = c27[0]["ts"], c27[-1]["ts"]
    warm = a + WARMUP_SHARE * (b - a)
    warm_base = enc.FingerprintBaseline().fit(lab_train + lab_cal + ctu20 + [f for f in c27 if f["ts"] < warm])
    rest = [f for f in c27 if f["ts"] >= warm]
    res["ctu27"]["with_warmup"] = rates(rest, enc.EncryptedAnalyzer(warm_base, model).analyze(rest))

    # lab test sessions, in two views
    for view in ("separate", "shared"):
        all_f, all_v, per_session = [], [], []
        for n in test:
            m = json.load(open(os.path.join(LAB, n + ".json")))
            fl = flows[n]
            remap = shared_sources(fl, m, m["seed"]) if view == "shared" else {}
            v = analyzer.analyze(fl, (lambda f, r=remap: r.get(f["src_ip"], f["src_ip"])) if remap else None)
            all_f += fl
            all_v += v
            per_session.append((m, fl, v))
        res[f"lab_test_{view}"] = {"false_alarms": rates(all_f, all_v), "detection": detection(all_f, all_v, per_session)}

    # headline: combined recall against false alarms on every normal encrypted flow that was not in training
    head = {}
    for view in ("separate", "shared"):
        # each view's recall goes with the same view's false alarms (in the shared view, normal flows can
        # be flagged because they share a beacon series or a volume window with an attacker)
        pools = {"lab_test": res[f"lab_test_{view}"]["false_alarms"], "ctu27": res["ctu27"]["network_baseline"],
                 "ctu27_warmup": res["ctu27"]["with_warmup"]}
        k = pools["lab_test"]["combined"]["flagged"] + pools["ctu27"]["combined"]["flagged"]
        n = pools["lab_test"]["normal_flows"] + pools["ctu27"]["normal_flows"]
        pools["lab_test+ctu27"] = {"normal_flows": n, "combined": {"flagged": k, "fpr": round(k / n, 6),
                                                                    "ci95": wilson(k, n)}}
        r = res[f"lab_test_{view}"]["detection"]
        for name, pool in pools.items():
            fpr = pool["combined"]["fpr"]
            head[f"{view}/{name}"] = {"recall_macro": r["recall_macro_over_tools"], "recall_pooled": r["recall_pooled_flows"],
                                      "fpr": fpr, "fpr_ci95": pool["combined"]["ci95"], "precision_at_1_in_1000_macro": precision_at(r["recall_macro_over_tools"], fpr),
                                      "precision_at_1_in_1000_pooled": precision_at(r["recall_pooled_flows"], fpr)}
    res["headline"] = head
    return res


def handshake_order(pcap: str, manifest: dict | None) -> dict:
    """Diagnostic (added after the test, changes no result): for each TCP connection to port 443, does the
    ClientHello's first segment arrive first? If not, the parser, which joins segments in arrival order,
    gives that flow no metadata and it is not scored."""
    from ngfw.capture.pcap_flows import packets
    conns: dict = {}
    for body, p in packets(pcap):
        if p.proto != "tcp" or p.dport != 443:
            continue
        key = (p.src, p.sport, p.dst)
        if p.syn and not p.ack:
            conns[key] = []                                   # a new connection on this 4-tuple
        segs = conns.get(key)
        if segs is not None and body and len(segs) < 4:
            segs.append(body[:6])
    out: dict = defaultdict(Counter)
    for (src, _, _), segs in conns.items():
        who = "normal"
        if manifest and src not in manifest["benign_sources"]:
            who = next((a["tool"] for a in manifest["attacks"] if a["src_ip"] == src), "unlabelled")
        hello = [i for i, b in enumerate(segs) if b[:3] in (b"\x16\x03\x01", b"\x16\x03\x03") and b[5:6] == b"\x01"]
        kind = "no_data" if not segs else "hello_first" if hello[:1] == [0] else "hello_later" if hello else "no_hello_start"
        out[who][kind] += 1
    return {k: dict(v) for k, v in out.items()}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=["extract", "evaluate", "diagnose"])
    ap.add_argument("--parallel", type=int, default=4)
    ap.add_argument("--only", help="comma-separated capture names to extract")
    a = ap.parse_args()
    if a.step == "extract":
        todo = [s for s in sources() if not a.only or s[0] in a.only.split(",")]
        with cf.ProcessPoolExecutor(a.parallel) as ex:
            for r in ex.map(_extract_one, todo):
                print(json.dumps(r), flush=True)
        return
    if a.step == "diagnose":
        todo = [(n, p, m) for n, p, m in sources() if n.startswith("enc-")]
        with cf.ProcessPoolExecutor(a.parallel) as ex:
            got = dict(zip([n for n, _, _ in todo],
                           ex.map(handshake_order, [p for _, p, _ in todo],
                                  [json.load(open(m)) for _, _, m in todo])))
        os.makedirs(OUT, exist_ok=True)
        with open(os.path.join(OUT, "handshake-order.json"), "w") as f:
            json.dump(got, f, indent=1)
        print(json.dumps(got, indent=1))
        return
    random.seed(0)
    res = evaluate()
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "results.json"), "w") as f:
        json.dump(res, f, indent=1, default=str)
    print(json.dumps(res["headline"], indent=1))


if __name__ == "__main__":
    main()
