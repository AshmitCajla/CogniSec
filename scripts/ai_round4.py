"""Round 4 of docs/EXPERIMENTAL_METHODOLOGY.md: train on everything studied so far, test on eight new tools.

    python -m scripts.ai_round4 build --lab LAB_DIR --ctu20 FILE --ctu27 FILE --data NEW_DATASET_DIR
    python -m scripts.ai_round4 run --data DATASET_DIR --current artifacts/flow_model --out OUT --model NEW_MODEL_DIR
    python -m scripts.ai_round4 runs --lab R4_LAB_DIR --model MODEL_DIR [--model MODEL_DIR ...] --out FILE

The same procedure as round 3 (choose on select, calibrate, then test once), with round 3's test sessions
moved to training. ``runs`` adds the run-level measure planned for round 4: for each attack run in the new
sessions, whether the model raised at least five alerts on that attacker's flows.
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

import scripts.ai_round3 as r3  # noqa: E402
from ngfw.data.capture_dataset import build  # noqa: E402
from scripts.traffic_sessions import KNOWN, NEW_IN_ROUND_3, NEW_IN_ROUND_4  # noqa: E402

TRAIN_TOOLS = {*KNOWN, *r3.TRAIN_EXTRA, *NEW_IN_ROUND_3}
ALLOWED = {"train": TRAIN_TOOLS, "select": {*TRAIN_TOOLS, *r3.SELECT_ONLY}, "calibrate": set(KNOWN)}
RUN_ALERTS = 5          # a run counts as detected by the model with at least this many alerting flows


def split_of(session: str) -> str:
    """Rounds 1-3 have all been studied, so they are development data. Only r4test-* are tested."""
    for prefix, split in (("r4test-", "test"), ("r3test-", "train"), ("r2test-", "select"), ("test-", "train"),
                          ("train-", "train"), ("select-", "select"), ("calibrate-", "calibrate")):
        if session.startswith(prefix):
            return split
    raise ValueError(f"unexpected session {session!r}")


def run(a) -> None:
    # Round 3's procedure, with this round's splits, tools and test sessions.
    r3.ALLOWED.clear()
    r3.ALLOWED.update(ALLOWED)
    r3.run(a, test_prefix="r4test-", round_no=4)


def runs(a) -> None:
    """Run-level detection by the model on the new sessions: own address, every flow of the run."""
    from ngfw.models.flow_engine import FlowEngine
    from scripts.replay_rules import read
    from ngfw.dataplane.inline import InlineEngine
    from ngfw.dataplane.flowtracker import FlowTracker
    from ngfw.firewall.enforcer import Enforcer
    from ngfw.firewall.protections import ProtectionConfig, ProtectionEngine
    from ngfw.data.features import FEATURES
    engines = {p: FlowEngine.load(p) for p in a.model}
    out = {"run_alerts_needed": RUN_ALERTS, "models": {p: e.manifest["model_version"] for p, e in engines.items()},
           "tools": defaultdict(lambda: {"runs": 0, **{p: 0 for p in a.model}})}
    for mpath in sorted(glob.glob(os.path.join(a.lab, "r4test-*.json"))):
        with open(mpath) as f:
            m = json.load(f)
        flows: list = []
        eng = InlineEngine(enforcer=Enforcer(), protection=ProtectionEngine(ProtectionConfig()), on_flow=flows.append,
                           tracker=FlowTracker(idle_timeout_s=15, signals=True))
        eng._install = lambda v, s: False
        last = None
        for p, ts, _ in read(mpath[:-5] + ".pcap"):
            if p is not None:
                eng.on_packet(p)
            if last is None or ts - last >= 2:
                eng.housekeeping(ts)
                last = ts
        eng.housekeeping(last + 1000)
        by_src = defaultdict(list)
        for fl in flows:
            by_src[fl["src_ip"]].append([float(fl["features"].get(k, 0.0)) for k in FEATURES])
        tools = defaultdict(set)
        for atk in m["attacks"]:
            tools[atk["src_ip"]].add(atk["tool"])
        for src, names in tools.items():
            if len(names) > 1:
                continue
            tool = next(iter(names))
            out["tools"][tool]["runs"] += 1
            X = np.array(by_src.get(src) or np.zeros((0, len(FEATURES))))
            for p, e in engines.items():
                alerts = int((e.score_matrix(X)[1] >= e.threshold).sum()) if len(X) else 0
                out["tools"][tool][p] += alerts >= min(RUN_ALERTS, max(1, len(X)))
    out["tools"] = dict(out["tools"])
    with open(a.out, "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    for x in ("--lab", "--ctu20", "--ctu27", "--data"):
        b.add_argument(x, required=True)
    r = sub.add_parser("run")
    for x in ("--data", "--current", "--out", "--model"):
        r.add_argument(x, required=True)
    k = sub.add_parser("runs")
    k.add_argument("--lab", required=True)
    k.add_argument("--model", action="append", required=True)
    k.add_argument("--out", required=True)
    a = ap.parse_args()
    if a.cmd == "run":
        return run(a)
    if a.cmd == "runs":
        return runs(a)
    m = build(a.lab, [("ctu-normal-20", a.ctu20, "train"), ("ctu-normal-27", a.ctu27, "external_test")], a.data,
              with_views=True, plan={"split_of": split_of, "allowed": ALLOWED})
    print("dataset", m["dataset_id"])


if __name__ == "__main__":
    main()
