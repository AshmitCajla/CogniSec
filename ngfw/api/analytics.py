"""SOC analytics for the console: threat heatmaps, the gateway topology and per-device risk timelines.

Everything here is derived from data the product already keeps: flow and admin records in the
audit log (which survive restarts), the live connection table, the host inventory and the
firewall rules. Nothing is estimated or invented: an empty window gives empty charts.
"""
from __future__ import annotations

import ipaddress
import math
import time
from collections import Counter, defaultdict

# window (hours) -> bucket width (seconds)
WINDOWS = {1: 300, 6: 1800, 24: 3600, 168: 21600}
BLOCKING = ("BLOCK", "ISOLATE")
APPLIED = ("enforced", "simulated")
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]
RISK_DECAY = 0.8        # how much of a bucket's risk carries into the next one
MAX_RECORDS = 10000     # newest audit records read for one answer


def _is_threat(ev: dict) -> bool:
    return ev.get("label") not in (None, "BENIGN", "RULE_MATCH")


def _blocked(ev: dict) -> bool:
    return ev.get("label") == "RULE_MATCH" or (ev.get("action") in BLOCKING and ev.get("enforcement") in APPLIED)


def _pending(ev: dict) -> bool:
    return ev.get("enforcement") == "awaiting_approval"


def zone_of(ip: str, segment: str | None) -> str:
    """The policy segment, or for an address outside every segment its private /24, or ``internet``."""
    if segment and segment not in ("?", "internet"):
        return segment
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "internet"
    if any(a in net for net in PRIVATE if net.version == a.version):     # RFC 1918 and unique-local only
        net = ipaddress.ip_network(f"{ip}/{24 if a.version == 4 else 64}", strict=False)
        return f"lab {net}"
    return "internet"


def build(n, hours: int = 24, sources: int = 12, devices: int = 8, edges: int = 120) -> dict:
    hours = min(WINDOWS, key=lambda h: abs(h - hours))
    step = WINDOWS[hours]
    now = time.time()
    end = (int(now) // step + 1) * step
    start = end - hours * 3600
    buckets = list(range(start, end, step))
    records = [r for r in n.audit.search("", "flow", MAX_RECORDS) if start <= float(r.get("ts") or 0) < end]
    truncated = len(records) >= MAX_RECORDS

    def slot(ts) -> int:
        return start + (int(float(ts)) - start) // step * step

    by_type: Counter = Counter()
    by_src: Counter = Counter()
    src_total: Counter = Counter()
    risk_raw: dict[str, dict[int, float]] = defaultdict(dict)
    alerts_at: dict[str, Counter] = defaultdict(Counter)
    edge_ev: dict[tuple[str, str], Counter] = defaultdict(Counter)
    for r in records:
        s, d, t = r.get("src_ip"), r.get("dst_ip"), slot(r["ts"])
        if s and d:
            e = edge_ev[(s, d)]
            e["seen"] += 1
            e["blocked"] += _blocked(r)
            e["pending"] += _pending(r)
            e["threats"] += _is_threat(r)
        if not _is_threat(r) or not s:
            continue
        by_type[(r["label"], t)] += 1
        by_src[(s, t)] += 1
        src_total[s] += 1
        score = float(r.get("threat_score") or r.get("confidence") or 0.0)
        risk_raw[s][t] = max(risk_raw[s].get(t, 0.0), min(1.0, score))
        alerts_at[s][t] += 1

    top_sources = [ip for ip, _ in src_total.most_common(sources)]
    heat_type = [{"row": lab, "t": t, "count": c} for (lab, t), c in by_type.items()]
    heat_src = [{"row": ip, "t": t, "count": c} for (ip, t), c in by_src.items() if ip in top_sources]

    # Risk: the highest threat score in each bucket, carried forward with decay, on a 0-100 scale
    risk = []
    for ip in sorted(risk_raw, key=lambda ip: (-max(risk_raw[ip].values()), -src_total[ip]))[:devices]:
        level, points = 0.0, []
        for t in buckets:
            level = max(risk_raw[ip].get(t, 0.0), level * RISK_DECAY)
            points.append({"t": t, "risk": round(level * 100, 1), "alerts": alerts_at[ip].get(t, 0)})
        risk.append({"ip": ip, "peak": round(max(risk_raw[ip].values()) * 100, 1), "alerts": src_total[ip],
                     "points": points})

    # Topology: every connection passes the gateway. Blocked ones stop there.
    n.fw._refresh()
    rule_src = {r.src_ip: r.action for r in n.fw.rules.values() if r.action in BLOCKING and r.src_ip}
    inventory = {h["ip"]: h for h in n.host_inventory()}
    live = dict(n.edges)
    keys = set(live) | set(edge_ev)
    ranked = sorted(keys, key=lambda k: (-(edge_ev[k]["blocked"] + edge_ev[k]["threats"]),
                                         -live.get(k, {}).get("count", edge_ev[k]["seen"])))[:edges]
    links, nodes = [], {}
    for s, d in ranked:
        le, ae = live.get((s, d), {}), edge_ev.get((s, d), Counter())
        state = ("blocked" if ae["blocked"] or s in rule_src else "pending" if ae["pending"]
                 else "threat" if ae["threats"] or le.get("threat", 0) > 0.5 else "allowed")
        links.append({"source": s, "target": d, "flows": max(le.get("count", 0), ae["seen"]),
                      "threat": round(float(le.get("threat", 0.0)), 3), "label": le.get("label"),
                      "blocked": ae["blocked"], "pending": ae["pending"], "threats": ae["threats"], "state": state})
        for ip, role in ((s, "source"), (d, "destination")):
            h = inventory.get(ip, {})
            node = nodes.setdefault(ip, {"id": ip, "zone": zone_of(ip, h.get("segment") or n.pdp.segment_of(ip)),
                                         "out": 0, "in": 0, "threat": float(h.get("max_threat", 0.0)),
                                         "status": h.get("status", "active"), "rule": rule_src.get(ip)})
            node["out" if role == "source" else "in"] += links[-1]["flows"]
    for node in nodes.values():
        node["side"] = "inside" if node["in"] > node["out"] else "outside"
    return {"window_hours": hours, "bucket_seconds": step, "buckets": buckets, "generated": now,
            "records": len(records), "truncated": truncated,
            "heatmap": {"by_type": heat_type, "by_source": heat_src, "types": sorted({r["row"] for r in heat_type}),
                        "sources": top_sources},
            "topology": {"gateway": {"id": "gateway", "label": "CogniSecure gateway",
                                     "enforcing": bool(n.fw.status().get("live"))},
                         "nodes": sorted(nodes.values(), key=lambda x: (x["zone"], x["id"])), "links": links},
            "risk": risk, "risk_decay": RISK_DECAY,
            "summary": {"threats": sum(src_total.values()), "sources": len(src_total),
                        "blocked_links": sum(1 for x in links if x["state"] == "blocked"),
                        "peak_risk": max((x["peak"] for x in risk), default=0.0),
                        "log_scale_max": math.log1p(max(by_type.values(), default=0))}}
