"""Every firewall state, what it means, and which changes are valid.

There are two kinds. A **decision** is what should happen to traffic. A **rule state** is what is
really true of the rule that carries it out. Keeping them apart is what stops the product from
calling a failed or simulated rule a successful block.

:class:`Lifecycle` compares each rule and approval with its last recorded state and returns every
change, so changes made by another process, by expiry, or while the service was down are still
audited.
"""
from __future__ import annotations

import time

DECISIONS = {
    "ALLOW": "Traffic passes. An ALLOW rule never overrides a more severe rule.",
    "MONITOR": "Traffic passes and is logged. Nothing is blocked.",
    "RATE_LIMIT": "Packets above the rate limit are dropped.",
    "BLOCK": "Matching packets are dropped.",
    "ISOLATE": "All traffic to and from one host is dropped, except to management networks.",
    "UNINSPECTED": "The traffic was not analysed. It passes unless an existing rule stops it.",
}
RULE_STATES = {
    "PENDING_APPROVAL": "Proposed. Nothing happens until a person approves it.",
    "ENFORCED": "A readback confirmed that the rule is in the kernel. This does not prove that matching "
                "traffic exists; packet counters show that.",
    "SIMULATED": "Recorded only. Real traffic is not affected.",
    "ENFORCEMENT_FAILED": "Requested, but not confirmed in the kernel. Treat the traffic as not blocked. "
                          "It is retried automatically.",
    "EMERGENCY_STOP": "Kept in the list but not applied, because an administrator stopped all enforcement.",
    "EXPIRED": "Its time ran out, so it no longer applies.",
    "REMOVED": "A person, or an undo, removed it.",
    "REJECTED": "A person refused the proposed action.",
    "EXECUTED": "A person approved the action and it ran. Any rule it made has its own state.",
}
_LIVE = {"ENFORCED", "SIMULATED", "ENFORCEMENT_FAILED", "EMERGENCY_STOP"}
TRANSITIONS: dict[str | None, set[str]] = {
    None: _LIVE | {"PENDING_APPROVAL"},
    "PENDING_APPROVAL": {"EXECUTED", "REJECTED", "ENFORCEMENT_FAILED", "EXPIRED"},
    **{s: (_LIVE - {s}) | {"EXPIRED", "REMOVED"} for s in _LIVE},
    "EXPIRED": set(), "REMOVED": set(), "REJECTED": set(), "EXECUTED": set(),
}
FROM_ENFORCEMENT = {"enforced": "ENFORCED", "simulated": "SIMULATED", "failed": "ENFORCEMENT_FAILED",
                    "emergency_stop": "EMERGENCY_STOP"}
FROM_APPROVAL = {"pending": "PENDING_APPROVAL", "executed": "EXECUTED", "rejected": "REJECTED",
                 "failed": "ENFORCEMENT_FAILED"}       # "approved" is brief: the action is running
APPROVAL_TTL = 86400


def valid(old: str | None, new: str) -> bool:
    return new in TRANSITIONS.get(old, set())


class Lifecycle:
    NS, HISTORY = "rule_states", "rule_history"

    def __init__(self, store=None):
        self.store = store
        self.known: dict[str, dict] | None = None if store is not None else {}
        self.recent: list[dict] = []

    def _remember(self, key: str, rec: dict | None) -> None:
        if self.known is None:
            raise RuntimeError("the saved states have not been loaded")
        if rec is None:
            self.known.pop(key, None)
        else:
            self.known[key] = rec
        if self.store is not None:
            if rec is None:
                self.store.hdel(self.NS, key)
            else:
                self.store.hset(self.NS, key, rec)

    def _change(self, key: str, rec: dict, new: str, out: list) -> None:
        old = rec.get("state")
        change = {"id": key, "from": old, "to": new, "valid": valid(old, new), "ts": time.time(),
                  **{k: rec.get(k) for k in ("action", "src_ip", "dst_ip", "source")}}
        self.recent = [*self.recent, change][-500:]
        if self.store is not None:
            self.store.hset(self.HISTORY, f"{time.time_ns():x}-{key}", change, ttl=7 * 86400)
        out.append(change)
        # A finished approval stays in the store for a day, so remember it or it would look new.
        # Finished rules are gone, and can be forgotten.
        done = not TRANSITIONS[new]
        self._remember(key, None if done and not key.startswith("appr-") else {**rec, "state": new})

    def observe(self, rules: list[dict], approvals: list[dict]) -> list[dict]:
        """Compare with the last recorded states, and return what changed."""
        if self.known is None:
            self.known = {r["id"]: r for r in self.store.hvals(self.NS)}
        out: list[dict] = []
        now = time.time()
        for r in rules:
            key, new = r["rule_id"], FROM_ENFORCEMENT[r["enforcement"]]
            rec = {"id": key, "state": None, **{k: r.get(k) for k in ("action", "src_ip", "dst_ip", "source")},
                   "expires": r.get("expires")}
            old = self.known.get(key)
            if old is None or old["state"] != new:
                self._change(key, {**rec, "state": old["state"] if old else None}, new, out)
            elif old.get("expires") != rec["expires"]:      # renewed
                self._remember(key, {**rec, "state": new})
        for a in approvals:
            decided = FROM_APPROVAL.get(a["status"])
            old = self.known.get(a["id"])
            if decided is None or (old and old["state"] == decided):
                continue
            new = decided
            rec = {"id": a["id"], "state": old["state"] if old else None, "action": a["action"],
                   "src_ip": (a.get("event") or {}).get("src_ip"), "dst_ip": (a.get("event") or {}).get("dst_ip"),
                   "source": a.get("playbook"), "expires": a["proposed_at"] + APPROVAL_TTL}
            if old is None and new != "PENDING_APPROVAL":   # proposed and decided between two checks
                self._change(a["id"], rec, "PENDING_APPROVAL", out)
                rec["state"] = "PENDING_APPROVAL"
            self._change(a["id"], rec, new, out)
        present = {r["rule_id"] for r in rules} | {a["id"] for a in approvals}
        for key in [k for k in self.known if k not in present]:
            rec = self.known[key]
            due = rec.get("expires") is not None and now >= rec["expires"] - 1
            if key.startswith("appr-"):
                if rec["state"] == "PENDING_APPROVAL":
                    self._change(key, rec, "EXPIRED", out)
                self._remember(key, None)
            else:
                self._change(key, rec, "EXPIRED" if due else "REMOVED", out)
        return out

    def history(self, limit: int = 200) -> list[dict]:
        rows = self.store.hvals(self.HISTORY) if self.store is not None else self.recent
        return sorted(rows, key=lambda c: -c["ts"])[:limit]
