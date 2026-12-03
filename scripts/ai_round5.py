"""Round 5 of docs/EXPERIMENTAL_METHODOLOGY.md: score the shipped model once on the new sessions, and combine
its run-level result with the rules'.

    python -m scripts.ai_round5 build --lab LAB_DIR --data NEW_DATASET_DIR
    python -m scripts.ai_round5 score --data DATASET_DIR --model artifacts/flow_model --out FILE
    python -m scripts.ai_round5 combine --before RULES_BEFORE.json --after RULES_AFTER.json --model-runs FILE --out FILE

No model is trained or chosen in round 5. ``build`` reads only the ``r5test-*`` sessions (each capture's
context comes from that capture alone). ``score`` reports, in the view where each attacker has its own
address: recall per tool, false alarms on normal flows, and each attack run (one tool from one address)
as detected when at least five of its flows alert, or all of them if it has fewer. ``combine`` puts the
rules before and after, the model and "rules or model" side by side, per tool and per round 4 gap.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402

from scripts.traffic_sessions import GAPS, NEW_IN_ROUND_5  # noqa: E402

RUN_ALERTS = 5
# The flow tracker makes no flows from ICMP, so the model never sees these tools. They are left out of the
# model's dataset and count as runs the model did not detect.
NO_FLOWS = {"hping_icmp_flood"}


def build(a) -> None:
    import glob
    import tempfile
    from ngfw.data.capture_dataset import build as build_dataset
    with tempfile.TemporaryDirectory() as tmp:
        for path in sorted(glob.glob(os.path.join(a.lab, "r5test-*.json"))):
            with open(path) as f:
                m = json.load(f)
            m["attacks"] = [r for r in m["attacks"] if r["tool"] not in NO_FLOWS]
            with open(os.path.join(tmp, os.path.basename(path)), "w") as f:
                json.dump(m, f)
            os.symlink(os.path.abspath(path[:-5] + ".pcap"), os.path.join(tmp, os.path.basename(path)[:-5] + ".pcap"))
        m = build_dataset(tmp, [], a.data, with_views=True, only=("r5test-",),
                          plan={"split_of": lambda s: "test", "allowed": {}})
    print("dataset", m["dataset_id"])


def score(a) -> None:
    from ngfw.data.capture_dataset import load
    from ngfw.models.flow_engine import FlowEngine
    data, manifest = load(a.data)
    te = data["test"]
    if not all(str(c).startswith("r5test-") for c in te["capture"]):
        raise SystemExit("this dataset holds sessions other than round 5's")
    eng = FlowEngine.load(a.model)
    own = te["view"] == "normal"
    alert = np.zeros(len(te["y"]), bool)
    alert[own] = eng.score_matrix(te["X"][own])[1] >= eng.threshold
    normal = own & (te["y"] == 0)
    out = {"model": eng.manifest["model_version"], "threshold": eng.threshold, "dataset": manifest["dataset_id"],
           "view": "normal (own address)", "run_alerts_needed": RUN_ALERTS,
           "normal_flows": int(normal.sum()), "normal_false_alarms": int(alert[normal].sum()),
           "recall_by_tool": {}, "runs": []}
    for tool in sorted(set(te["tool"][own & (te["y"] != 0)].tolist())):
        idx = own & (te["tool"] == tool)
        out["recall_by_tool"][tool] = {"flows": int(idx.sum()), "alerts": int(alert[idx].sum()),
                                       "recall": round(float(alert[idx].mean()), 4)}
    groups = defaultdict(list)
    for i in np.flatnonzero(own & (te["y"] != 0)):
        groups[(str(te["capture"][i]), str(te["src"][i]), str(te["tool"][i]))].append(i)
    for (cap, src, tool), idx in sorted(groups.items()):
        n = int(alert[idx].sum())
        out["runs"].append({"session": cap, "src": src, "tool": tool, "flows": len(idx), "alerts": n,
                            "detected": n >= min(RUN_ALERTS, len(idx))})
    with open(a.out, "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps({"runs": len(out["runs"]), "false_alarms": out["normal_false_alarms"]}))


def combine(a) -> None:
    def runs(path):
        with open(path) as f:
            lab = json.load(f)["lab"]
        return {(r["session"], r["src"]): r for r in lab["runs"]}, lab
    before, lab_before = runs(a.before)
    after, lab_after = runs(a.after)
    with open(a.model_runs) as f:
        model = {(r["session"], r["src"]): r["detected"] for r in json.load(f)["runs"]}
    if set(before) != set(after):
        raise SystemExit("the two rule replays did not see the same attack runs")
    per_tool: dict = defaultdict(lambda: defaultdict(int))
    for key, r in sorted(after.items()):
        t = per_tool[r["tool"]]
        t["runs"] += 1
        t["rules_before"] += bool(before[key]["rules"])
        t["rules_after"] += bool(r["rules"])
        if key not in model and r["tool"] not in NO_FLOWS:
            raise SystemExit(f"the model has no result for {key}")
        t["model"] += bool(model.get(key))
        t["either_before"] += bool(before[key]["rules"]) or bool(model.get(key))
        t["either_after"] += bool(r["rules"]) or bool(model.get(key))
    keys = ("runs", "rules_before", "rules_after", "model", "either_before", "either_after")
    groups = {**{f"gap: {g}": tools for g, tools in GAPS.items()},
              "other new tools": [t for t in NEW_IN_ROUND_5 if not any(t in v for v in GAPS.values())],
              "known tools": [t for t in per_tool if t not in NEW_IN_ROUND_5]}
    out = {"per_tool": {t: dict(v) for t, v in sorted(per_tool.items())},
           "per_group": {g: {k: sum(per_tool[t][k] for t in tools if t in per_tool) for k in keys}
                         for g, tools in groups.items()},
           "normal_sources": {"slots": lab_after["normal_source_slots"],
                              "before": {"blocked_or_limited": lab_before["normal_sources_blocked_or_limited"],
                                         "alerted_only": lab_before["normal_sources_alerted_only"]},
                              "after": {"blocked_or_limited": lab_after["normal_sources_blocked_or_limited"],
                                        "alerted_only": lab_after["normal_sources_alerted_only"]}},
           "model_cannot_see": sorted(NO_FLOWS)}
    with open(a.out, "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out["per_group"], indent=1))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--lab", required=True)
    b.add_argument("--data", required=True)
    s = sub.add_parser("score")
    for x in ("--data", "--model", "--out"):
        s.add_argument(x, required=True)
    c = sub.add_parser("combine")
    for x in ("--before", "--after", "--model-runs", "--out"):
        c.add_argument(x, required=True)
    a = ap.parse_args()
    {"build": build, "score": score, "combine": combine}[a.cmd](a)


if __name__ == "__main__":
    main()
