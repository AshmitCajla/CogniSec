"""Live Attack Theatre: one small answer that tells the story of each recent attack, for a presenter view.

Every stage comes from records the product already keeps: flow events, approval requests, the
firewall's rules, the kernel's packet counters and the host inventory. A stage that did not happen
is reported as not reached; nothing is inferred to make the story look complete. The answer is
small, so the view keeps working over a slow phone hotspot.
"""
from __future__ import annotations

import os
import time

from ..firewall.enforcer import EnforcementError

WINDOW = 1800           # seconds of history that count as "recent"
BLOCKING = ("BLOCK", "ISOLATE", "RATE_LIMIT")
STAGES = ["Packet seen", "Detected", "Awaiting approval", "Approved", "Kernel rule enforced", "Undone", "Recovered"]


def _is_threat(ev: dict) -> bool:
    return ev.get("type") == "flow" and ev.get("label") not in (None, "BENIGN", "RULE_MATCH")


def _detector(ev: dict) -> dict:
    """Who detected it: a deterministic rule (protection, intel) or the AI model. Only protection
    events carry ``detector``; the AI's verdicts do not."""
    if ev.get("detector") or str(ev.get("rationale") or "").startswith("deterministic protection"):
        return {"kind": "rule", "name": ev.get("detector") or "protection"}
    if ev.get("threat_intel"):
        return {"kind": "rule", "name": "threat intelligence"}
    return {"kind": "ai", "name": "AI model"}


def _explain(ev: dict) -> str:
    r = str(ev.get("rationale") or "").strip()
    if r.startswith("deterministic protection — "):
        r = r[len("deterministic protection — "):]
    return (r[:1].upper() + r[1:]) if r else f"{str(ev.get('label', 'threat')).replace('_', ' ').lower()} detected"


def _past_rule(history: list[dict], src: str) -> dict | None:
    """The latest blocking rule for this source that was in force and has since gone, from the
    lifecycle history: when it took effect, and whether it was removed or expired."""
    mine = sorted((h for h in history if h.get("src_ip") == src and h.get("action") in BLOCKING),
                  key=lambda h: float(h["ts"]))
    for start in reversed([h for h in mine if h.get("to") in ("ENFORCED", "SIMULATED")]):
        end = next((h for h in mine if h["id"] == start["id"] and h.get("to") in ("REMOVED", "EXPIRED")
                    and float(h["ts"]) >= float(start["ts"])), None)
        if end is not None:
            return {**start, "ended": end["to"].lower(), "ended_at": float(end["ts"])}
    return None


def build(n, role_can_see_approvals: bool, limit: int = 4) -> dict:
    now = time.time()
    events = [e for e in list(n.events) if float(e.get("ts") or 0) >= now - WINDOW]
    n.fw._refresh()
    rules = {r.rule_id: r for r in n.fw.rules.values()}
    kernel, kernel_error = {}, None
    if n.fw.live:
        try:
            kernel = n.fw.backend.counters()
        except EnforcementError as e:
            kernel_error = str(e)
    approvals = n.safety.all_approvals() if n.safety else []
    hosts = {h["ip"]: h for h in n.hosts.records()}
    try:        # rule states over time, so a rule that was since undone or expired still shows
        history = [h for h in n.lifecycle.history(500) if float(h.get("ts") or 0) >= now - WINDOW
                   and not str(h.get("id", "")).startswith("appr-")]
    except Exception:   # noqa: BLE001 - the history is a nice-to-have; the live rules still answer
        history = []
    approved_at = {e.get("approval_id"): e["ts"] for e in events
                   if e.get("type") == "admin" and e.get("action") == "APPROVAL_APPROVE" and e.get("approval_id")}

    by_src: dict[str, list[dict]] = {}
    for e in events:
        if _is_threat(e) and e.get("src_ip"):
            by_src.setdefault(e["src_ip"], []).append(e)
    order = sorted(by_src, key=lambda s: max(float(x["ts"]) for x in by_src[s]), reverse=True)[:limit]

    incidents = []
    for src in order:
        threats = sorted(by_src[src], key=lambda e: float(e["ts"]))
        first = threats[0]
        # the detection that drove the response: a rule's if there was one, else the AI's strongest
        best = max(threats, key=lambda e: (_detector(e)["kind"] == "rule", e.get("enforcement") in ("enforced", "simulated"),
                                           float(e.get("threat_score") or 0), float(e["ts"])))
        seen = min([float(e["ts"]) for e in events if e.get("src_ip") == src and e.get("type") == "flow"]
                   + [float(hosts.get(src, {}).get("first_seen") or now)])
        appr = next((a for a in sorted(approvals, key=lambda a: a.get("proposed_at", 0), reverse=True)
                     if (a.get("event") or {}).get("src_ip") == src and a.get("proposed_at", 0) >= now - WINDOW), None)
        rule = next((r for r in sorted(rules.values(), key=lambda r: r.created, reverse=True)
                     if r.src_ip == src and r.action in BLOCKING), None)
        rule_state = n.fw.enforcement(rule.rule_id) if rule else None
        detector = _detector(best)
        stage = {s: {"name": s, "state": "not_reached", "ts": None} for s in STAGES}

        def mark(name, ts=None, state="done", **extra):
            stage[name].update(state=state, ts=ts, **extra)

        mark("Packet seen", seen)
        mark("Detected", float(first["ts"]), detector=detector["kind"], by=detector["name"],
             label=best.get("label"), score=round(float(best.get("threat_score") or best.get("confidence") or 0), 3))
        ai_alone = False
        if appr and role_can_see_approvals:
            mark("Awaiting approval", appr.get("proposed_at"), approval_id=appr["id"])
            if appr.get("status") in ("approved", "executed", "failed"):
                mark("Approved", approved_at.get(appr["id"]), by=appr.get("approver"))
            elif appr.get("status") == "rejected":
                mark("Approved", None, state="refused", by=appr.get("approver"))
            elif appr.get("status") == "pending":
                stage["Awaiting approval"]["state"] = "now"
        elif appr:
            mark("Awaiting approval", appr.get("proposed_at"))
        if rule is not None:
            if not appr:
                mark("Awaiting approval", None, state="skipped")
                mark("Approved", None, state="skipped")
                # the rule came straight from a detection: the AI acted alone only if the AI detected it
                ai_alone = detector["kind"] == "ai" and not rule.source.startswith("manual")
            if rule_state == "enforced":
                mark("Kernel rule enforced", rule.created, rule_id=rule.rule_id, packets=kernel.get(rule.rule_id))
            elif rule_state == "simulated":
                mark("Kernel rule enforced", rule.created, state="simulated", rule_id=rule.rule_id)
            else:
                mark("Kernel rule enforced", rule.created, state="failed", rule_id=rule.rule_id)
        elif (past := _past_rule(history, src)) is not None:
            if not appr:
                mark("Awaiting approval", None, state="skipped")
                mark("Approved", None, state="skipped")
                ai_alone = detector["kind"] == "ai" and not str(past["source"] or "").startswith("manual")
            mark("Kernel rule enforced", past["ts"], state="done" if past["to"] == "ENFORCED" else "simulated",
                 rule_id=past["id"], ended=past["ended"], ended_at=past["ended_at"])
        elif best.get("enforcement") in ("enforced", "simulated") and best.get("rule_id"):
            mark("Kernel rule enforced", float(best["ts"]), state="expired", rule_id=best["rule_id"])
            ai_alone = detector["kind"] == "ai" and not appr
        if appr and appr.get("undone_at"):
            mark("Undone", appr["undone_at"], result=appr.get("undo_status"))
            back = float(hosts.get(src, {}).get("last_seen") or 0)
            if back > appr["undone_at"]:
                mark("Recovered", back)
        reached = [s for s in STAGES if stage[s]["state"] not in ("not_reached", "skipped")]
        current = reached[-1] if reached else "Packet seen"
        if stage["Awaiting approval"]["state"] == "now":
            current = "Awaiting approval"
        incidents.append({
            "attacker": src, "target": best.get("dst_ip"), "label": best.get("label"), "severity": best.get("severity"),
            "threats": len(threats), "explanation": _explain(best), "ai_alone": ai_alone, "current": current,
            "stages": [stage[s] for s in STAGES], "rule_id": rule.rule_id if rule else best.get("rule_id"),
            "last_ts": float(threats[-1]["ts"])})
    st = n.fw.status()
    return {
        "generated": now,
        "mode": {"safety": n.safety.mode if n.safety else None, "environment": os.getenv("NGFW_ENV", "dev"),
                 "enforcing": bool(st.get("live")), "suspended": bool(st.get("suspended")),
                 "backend": os.getenv("NGFW_BACKEND", "auto"), "fw_mode": os.getenv("NGFW_FW_MODE", "forward"),
                 "ai_acts_alone": bool(n.safety and n.safety.ml_trusted),
                 "ai_scope": [str(x) for x in (n.safety.ml_scope if n.safety else [])]},
        "kernel": {"available": n.fw.live and kernel_error is None, "error": kernel_error,
                   "packets_total": sum(kernel.values()) if kernel else 0},
        "incidents": incidents,
    }
