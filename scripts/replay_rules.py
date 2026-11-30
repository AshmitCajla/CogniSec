"""Replay captures through the fixed inline rules (and, in v2, the API's rules) and count decisions.

    python -m scripts.replay_rules CAPTURE.pcap ... [--lab LAB_DIR]

This changes nothing: enforcement is simulated and rules never stop the replay, so every decision
is counted. It runs on v1.2.0 and v2 code, so both can be compared on the same packets. For lab
sessions it also reports which attack sources were caught, and any normal source that was.
"""
import argparse
import glob
import json
import os
import sys
import time
from collections import Counter, defaultdict

sys.path.insert(0, os.getenv("REPLAY_CODE") or os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ngfw import __version__  # noqa: E402
from ngfw.dataplane.inline import InlineEngine  # noqa: E402
from ngfw.firewall.enforcer import Enforcer  # noqa: E402
from ngfw.firewall.protections import ProtectionConfig, ProtectionEngine  # noqa: E402

V2 = hasattr(ProtectionEngine, "resolve")


def replay(path: str) -> dict:
    """{(where, source, detector, action): number of times it triggered}"""
    import scapy.layers.inet6  # noqa: F401
    import scapy.layers.l2  # noqa: F401
    from scapy.utils import PcapReader

    from ngfw.dataplane.nfqueue import _parse
    hits: Counter = Counter()
    api = ProtectionEngine(ProtectionConfig())
    if V2:
        from ngfw.dataplane.flowtracker import FlowTracker
        kw = {"tracker": FlowTracker(idle_timeout_s=15, signals=True)}
    else:
        from ngfw.dataplane.flowtracker import FlowTracker
        kw = {"tracker": FlowTracker(idle_timeout_s=15)}

    def on_flow(f: dict) -> None:           # what the API does with each flow the sensor sends
        extra = {"outcome": f["outcome"], "dns_query": f["dns_query"]} if V2 else {}
        v = api.check(f["src_ip"], f["dst_ip"], f["dst_port"], f["features"], ts=f["ts"], **extra)
        if v is not None:
            hits[("api", f["src_ip"], v.detector, v.action)] += 1

    eng = InlineEngine(enforcer=Enforcer(), protection=ProtectionEngine(ProtectionConfig()), on_flow=on_flow, **kw)

    def install(v, src):
        hits[("inline", src, v.detector, v.action)] += 1
        return False                        # never blocked, so the replay continues
    eng._install = install
    packets, last = 0, None
    with PcapReader(path) as reader:
        for raw in reader:
            p = _parse(raw, float(raw.time))
            if p is None:
                continue
            packets += 1
            eng.on_packet(p)
            if last is None or p.ts - last >= 2:
                eng.housekeeping(p.ts)
                last = p.ts
    eng.housekeeping(last + 1000)
    return {"packets": packets, "hits": hits}


def rows(hits: Counter) -> list[dict]:
    return [{"where": w, "source": s, "rule": d, "action": a, "times": n} for (w, s, d, a), n in sorted(hits.items())]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("captures", nargs="*")
    ap.add_argument("--lab")
    a = ap.parse_args()
    out: dict = {"code_version": __version__, "note": "simulated; nothing was blocked", "captures": {}}
    for path in a.captures:
        t = time.time()
        r = replay(path)
        out["captures"][os.path.basename(path)] = {"packets": r["packets"], "decisions": rows(r["hits"]),
                                                   "seconds": round(time.time() - t, 1)}
    if a.lab:
        caught, total, benign_blocked, benign_alerted, benign_sources = defaultdict(int), defaultdict(int), [], [], 0
        by_rule: dict = defaultdict(Counter)
        for mpath in sorted(glob.glob(os.path.join(a.lab, "*.json"))):
            with open(mpath) as f:
                m = json.load(f)
            hits = replay(mpath[:-5] + ".pcap")["hits"]
            benign = set(m["benign_sources"])
            benign_sources += len(benign)
            for (w, s, d, act), _ in hits.items():
                if s in benign:
                    (benign_alerted if act == "MONITOR" else benign_blocked).append([m["session"], w, s, d, act])
            tools = defaultdict(set)
            for atk in m["attacks"]:
                tools[atk["src_ip"]].add(atk["tool"])
            for src, names in tools.items():
                if len(names) > 1:          # shared by two tools, so we cannot tell which one was caught
                    continue
                tool = next(iter(names))
                got = {(d, act) for (w, s, d, act) in hits if s == src}
                total[tool] += 1
                caught[tool] += bool(got)
                by_rule[tool].update(f"{d}:{act}" for d, act in got)
        out["lab"] = {"sessions": len(glob.glob(os.path.join(a.lab, "*.json"))),
                      "attack_runs_caught": {t: {"caught": caught[t], "runs": total[t], "rules": dict(by_rule[t])}
                                             for t in sorted(total)},
                      "normal_source_slots": benign_sources, "normal_sources_blocked_or_limited": benign_blocked,
                      "normal_sources_alerted_only": benign_alerted}
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
