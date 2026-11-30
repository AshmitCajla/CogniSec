"""EXPLORATORY checks, designed after the main results were seen. They change no model or threshold.

1. Mixed sources: each attacker shares an address with a normal user, as on a compromised laptop or
   behind NAT. Only the *context* changes. The packets stay the same.
2. First contact: results for flows with no earlier context from their source.

    python -m scripts.ai_exploratory --lab LAB_DIR --model artifacts/flow_model --out FILE.json
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402

from ngfw.capture.pcap_flows import extract  # noqa: E402
from ngfw.data.capture_dataset import IDLE_S, label_for  # noqa: E402
from ngfw.data.features import FEATURES, FeatureBuilder, transform  # noqa: E402
from ngfw.models.flow_engine import FlowEngine  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--lab", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    if os.path.exists(a.out):
        sys.exit(f"{a.out} already exists")
    eng = FlowEngine.load(a.model)
    got: dict = {k: defaultdict(list) for k in ("separate", "mixed")}
    first = defaultdict(list)
    for mp in sorted(glob.glob(os.path.join(a.lab, "test-*.json"))):
        with open(mp) as f:
            m = json.load(f)
        flows = extract(mp[:-5] + ".pcap", idle_timeout_s=IDLE_S, as_reported=True)
        labels = [label_for(f, m) for f in flows]
        busy = sorted({f["src_ip"] for f, lab in zip(flows, labels) if lab and lab[0] == "BENIGN"})
        shared = {}
        for i, src in enumerate(sorted({x["src_ip"] for x in m["attacks"]})):
            same = [b for b in busy if (":" in b) == (":" in src)]
            shared[src] = same[i % len(same)]
        hosts = set(shared.values())
        for mode in ("separate", "mixed"):
            b, X = FeatureBuilder(), []
            for f in flows:
                src = shared.get(f["src_ip"], f["src_ip"]) if mode == "mixed" else f["src_ip"]
                X.append(b.build(src, f["dst_ip"], f["dst_port"], f["ts"], f["features"], f["outcome"], f["dns_query"]))
            X = transform(np.array(X))
            hit = eng.score_matrix(X)[1] >= eng.threshold
            for f, lab, h, x in zip(flows, labels, hit, X):
                if lab is None:
                    continue
                kind = lab[1] if lab[0] != "BENIGN" else ("normal, sharing an attacker's address" if f["src_ip"] in hosts
                                                          else "normal, other addresses")
                got[mode][kind].append(bool(h))
                if mode == "separate" and x[FEATURES.index("ctx_flows_60s")] == 0:
                    first["attack" if lab[0] != "BENIGN" else "normal"].append(bool(h))
    out = {"note": "Exploratory: designed after the main results were seen. No model or threshold was changed.",
           "model": eng.manifest["model_version"], "mixed_sources": {}, "first_contact": {}}
    for kind in sorted(got["separate"]):
        out["mixed_sources"][kind] = {"flows": len(got["separate"][kind]),
                                      "flagged_with_separate_addresses": float(np.mean(got["separate"][kind])),
                                      "flagged_when_sharing": float(np.mean(got["mixed"][kind]))}
    for kind, v in first.items():
        out["first_contact"][kind] = {"flows_without_context": len(v), "flagged": float(np.mean(v)) if v else None}
    with open(a.out, "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
