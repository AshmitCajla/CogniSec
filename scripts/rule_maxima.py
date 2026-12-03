"""Measure what round 5's rules count, on normal traffic and on studied attacks, to choose their limits.

    python -m scripts.rule_maxima --lab LAB_DIR [--only PREFIXES] [CAPTURE.pcap ...] > OUT.json

Only for studied data (rounds 1-4 and the CTU captures). Running it on round 5 test sessions would be
tuning on test data. For each source it reports the largest value of each measure:

* ``turns`` and ``turns_per_s`` of one TCP connection: times the client sent data after the server had
  (a request on a kept-alive connection), and that number divided by the connection's length.
  ``busy_flows`` counts, per source, server and port, connections with at least ``--turns`` turns at
  ``--rate`` a second or more, within 10 s.
* ``reset_targets``: distinct targets in one 5-second observation where the source's first packet (no
  handshake, no data) got only a reset back.
* ``dns_names``: distinct long, random-looking names under one domain in 60 s, counting every name a
  flow carries (round 4's rule counted only each flow's first).
"""
import argparse
import glob
import json
import math
import os
import sys
from collections import defaultdict, deque

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ngfw.dataplane.flowtracker import FlowTracker  # noqa: E402
from ngfw.firewall.protections import _entropy  # noqa: E402
from scripts.replay_rules import read  # noqa: E402


def long_random(name: str) -> str | None:
    """The parent domain if the name passes the DNS-tunnel rule's length and randomness test."""
    labels = name.lower().rstrip(".").split(".")
    host = "".join(labels[:-2])
    if len(labels) < 3 or len(host) < 24 or _entropy(host) < 3.0:
        return None
    return ".".join(labels[-2:])


def measure(path: str, turns_min: int, rate_min: float) -> dict:
    t = FlowTracker(idle_timeout_s=15)
    best: dict = defaultdict(lambda: defaultdict(float))
    busy: dict = defaultdict(deque)             # (src, dst, port) -> times of busy connections
    dns: dict = defaultdict(deque)              # src -> (ts, parent, name)
    last = obs = None

    def flow(f: dict) -> None:
        src, x = f["src_ip"], f["features"]
        b = best[src]
        if x["proto_tcp"]:
            secs = x["duration_ms"] / 1000
            b["turns"] = max(b["turns"], f["turns"])
            if f["turns"] >= 10:
                b["turns_per_s"] = max(b["turns_per_s"], f["turns"] / max(secs, 0.001))
            if f["turns"] >= turns_min and f["turns"] / max(secs, 0.001) >= rate_min:
                q = busy[(src, f["dst_ip"], f["dst_port"])]
                q.append(f["ts"])
                while q and q[0] < f["ts"] - 10:
                    q.popleft()
                b["busy_flows"] = max(b["busy_flows"], len(q))
        if f["dst_port"] == 53:
            names = f["dns_queries"] or ([[f["ts"], f["dns_query"]]] if f["dns_query"] else [])
            q = dns[src]
            for ts, name in names:
                parent = long_random(name)
                if parent is None:
                    continue
                q.append((ts, parent, name))
                while q and q[0][0] < ts - 60:
                    q.popleft()
                b["dns_names"] = max(b["dns_names"], len({n for _, p, n in q if p == parent}))

    for p, ts, _ in read(path):
        if p is not None:
            done = t.observe(p)[1]
            if done is not None:
                flow(done)
        if last is None or ts - last >= 2:
            for f in t.prune_idle(ts):
                flow(f)
            last = ts
        if obs is None:
            obs = ts
        if ts - obs >= 5:
            for s, targets in t.resets.items():
                best[s]["reset_targets"] = max(best[s]["reset_targets"], len(targets))
            t.resets.clear()
            obs = ts
    for f in t.prune_idle(math.inf):
        flow(f)
    for s, targets in t.resets.items():
        best[s]["reset_targets"] = max(best[s]["reset_targets"], len(targets))
    return {s: dict(v) for s, v in best.items()}


MEASURES = ("turns", "turns_per_s", "busy_flows", "reset_targets", "dns_names")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("captures", nargs="*", help="captures of normal traffic only (every source is normal)")
    ap.add_argument("--lab")
    ap.add_argument("--only", default="")
    ap.add_argument("--turns", type=int, default=20)
    ap.add_argument("--rate", type=float, default=20.0)
    a = ap.parse_args()
    if any(os.path.basename(c).startswith("r5") for c in a.captures) or "r5" in a.only:
        raise SystemExit("round 5 sessions are test data: never measure them to choose a limit")
    normal: dict = {m: [0.0, None] for m in MEASURES}       # largest value, where
    attacks: dict = defaultdict(lambda: {m: [] for m in MEASURES})

    def note(where: str, src: str, vals: dict) -> None:
        for m in MEASURES:
            if vals.get(m, 0) > normal[m][0]:
                normal[m] = [round(vals[m], 2), f"{where} {src}"]

    for c in a.captures:
        for src, vals in measure(c, a.turns, a.rate).items():
            note(os.path.basename(c), src, vals)
    if a.lab:
        for mpath in sorted(glob.glob(os.path.join(a.lab, "*.json"))):
            name = os.path.basename(mpath)[:-5]
            if name.startswith("r5"):
                raise SystemExit("round 5 sessions are test data: never measure them to choose a limit")
            if a.only and not name.startswith(tuple(a.only.split(","))):
                continue
            with open(mpath) as f:
                m = json.load(f)
            tools = defaultdict(set)
            for atk in m["attacks"]:
                tools[atk["src_ip"]].add(atk["tool"])
            benign = set(m["benign_sources"])
            for src, vals in measure(mpath[:-5] + ".pcap", a.turns, a.rate).items():
                if src in benign:
                    note(name, src, vals)
                elif len(tools.get(src, ())) == 1:
                    tool = next(iter(tools[src]))
                    for k in MEASURES:
                        attacks[tool][k].append(round(vals.get(k, 0), 1))
            print(name, file=sys.stderr, flush=True)
    print(json.dumps({"turns_min": a.turns, "rate_min": a.rate, "normal_max": normal,
                      "attack_values": {t: v for t, v in sorted(attacks.items())}}, indent=1))


if __name__ == "__main__":
    main()
