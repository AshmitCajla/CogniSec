"""Replay captures through the fixed inline rules (and, in v2, the API's rules) and count decisions.

    python -m scripts.replay_rules CAPTURE.pcap ... [--lab LAB_DIR]

This changes nothing: enforcement is simulated and rules never stop the replay, so every decision
is counted. It runs on v1.2.0 and v2 code, so both can be compared on the same packets. For lab
sessions it also reports which attack sources were caught, and any normal source that was.
"""
import argparse
import glob
import inspect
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
# round 5: every DNS name of a flow, and the requests on a connection, where this code has them
PER_FLOW = [k for k in ("dns_queries", "turns") if k in inspect.signature(ProtectionEngine.check).parameters]


def read(path: str):
    """(packet or None, time, IP bytes) with whichever parser this version of the code has."""
    try:
        from ngfw.dataplane.packet import decode_frame, read_capture
    except ImportError:             # 2.0.0-rc1 and earlier used Scapy
        import scapy.layers.inet6  # noqa: F401
        import scapy.layers.l2  # noqa: F401
        from ngfw.dataplane.nfqueue import _parse
        from scapy.utils import PcapReader
        with PcapReader(path) as reader:
            for raw in reader:
                yield _parse(raw, float(raw.time)), float(raw.time), None
        return
    with open(path, "rb") as f:
        for ts, link, frame in read_capture(f):
            p, why, ip = decode_frame(frame, link, ts)
            yield p, ts, ip if why == "icmp" else None


def replay(path: str) -> dict:
    """{(where, source, detector, action): number of times it triggered}"""
    from ngfw.dataplane.flowtracker import FlowTracker
    hits: Counter = Counter()
    api = ProtectionEngine(ProtectionConfig())
    kw = {"tracker": FlowTracker(idle_timeout_s=15, **({"signals": True} if V2 else {}))}

    def on_flow(f: dict) -> None:           # what the API does with each flow the sensor sends
        extra = {"outcome": f["outcome"], "dns_query": f["dns_query"]} if V2 else {}
        extra.update({k: f.get(k) for k in PER_FLOW})
        v = api.check(f["src_ip"], f["dst_ip"], f["dst_port"], f["features"], ts=f["ts"], **extra)
        if v is not None:
            hits[("api", f["src_ip"], v.detector, v.action)] += 1

    eng = InlineEngine(enforcer=Enforcer(), protection=ProtectionEngine(ProtectionConfig()), on_flow=on_flow, **kw)

    def install(v, src):
        hits[("inline", src, v.detector, v.action)] += 1
        return False                        # never blocked, so the replay continues
    eng._install = install
    packets, last, looks = 0, None, hasattr(eng, "observations")
    for p, ts, icmp in read(path):
        if icmp is not None and looks:
            from ngfw.dataplane.packet import icmp_requester
            eng.icmp.update([s] if (s := icmp_requester(icmp)) else [])
        if p is not None:
            packets += 1
            eng.on_packet(p)
        if last is None or ts - last >= 2:
            eng.housekeeping(ts)
            for o in eng.observations(ts) if looks else ():
                v = api.observed(o["kind"], o["count"], o["seconds"], o.get("dst_ip") or "", o.get("dst_port") or 0)
                if v is not None:
                    hits[("api", o["src_ip"], v.detector, v.action)] += 1
            last = ts
    eng.housekeeping(last + 1000)
    return {"packets": packets, "hits": hits}


def rows(hits: Counter) -> list[dict]:
    return [{"where": w, "source": s, "rule": d, "action": a, "times": n} for (w, s, d, a), n in sorted(hits.items())]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("captures", nargs="*")
    ap.add_argument("--lab")
    ap.add_argument("--only", default="", help="comma-separated session name prefixes")
    a = ap.parse_args()
    out: dict = {"code_version": __version__, "note": "simulated; nothing was blocked", "captures": {}}
    for path in a.captures:
        t = time.time()
        r = replay(path)
        out["captures"][os.path.basename(path)] = {"packets": r["packets"], "decisions": rows(r["hits"]),
                                                   "seconds": round(time.time() - t, 1)}
    if a.lab:
        caught, total, benign_blocked, benign_alerted, benign_sources, sessions = defaultdict(int), defaultdict(int), [], [], 0, 0
        by_rule: dict = defaultdict(Counter)
        runs: list = []
        for mpath in sorted(glob.glob(os.path.join(a.lab, "*.json"))):
            if not os.path.basename(mpath).startswith(tuple(a.only.split(","))):
                continue
            with open(mpath) as f:
                m = json.load(f)
            sessions += 1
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
                runs.append({"session": m["session"], "src": src, "tool": tool, "rules": sorted(f"{d}:{a}" for d, a in got)})
        out["lab"] = {"sessions": sessions,
                      "attack_runs_caught": {t: {"caught": caught[t], "runs": total[t], "rules": dict(by_rule[t])}
                                             for t in sorted(total)},
                      "normal_source_slots": benign_sources, "normal_sources_blocked_or_limited": benign_blocked,
                      "normal_sources_alerted_only": benign_alerted, "runs": runs}
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
