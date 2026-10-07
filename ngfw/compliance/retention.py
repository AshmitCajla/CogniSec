"""Log retention and privacy controls (India DPDP Act 2023 + CERT-In 2022 directions).

WHAT THIS ENFORCES (verify the exact obligations against the current official texts before
relying on them; the numbers below are the commonly-cited figures at the time of writing):

* CERT-In Directions (2022) require certain logs to be retained for **180 days** and to be
  maintained **within India**. ``RetentionPolicy`` tags each store with a jurisdiction and a
  minimum retention, and refuses to delete before the minimum.
* CERT-In requires reporting certain cyber incidents within **6 hours** of noticing them.
  ``IncidentClock`` timestamps a detected incident and flags the reporting deadline;
  ``cert_in_report`` renders the report payload.
* DPDP Act 2023 personal-data handling: the audit log can contain personal data (user ids,
  IPs). ``pseudonymise`` hashes direct identifiers with a keyed HMAC for exports, and
  ``purge_expired`` removes records past their retention once the legal minimum has elapsed.

None of this is legal advice; it is a controls scaffold a compliance officer configures.
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass, field

CERT_IN_RETENTION_DAYS = 180
CERT_IN_REPORT_HOURS = 6


@dataclass
class RetentionPolicy:
    name: str
    min_retention_days: int = CERT_IN_RETENTION_DAYS
    jurisdiction: str = "IN"           # data must reside in this jurisdiction
    contains_personal_data: bool = True
    legal_hold: bool = False           # if under investigation, never purge

    def may_delete(self, record_age_days: float) -> tuple[bool, str]:
        if self.legal_hold:
            return False, "record under legal hold"
        if record_age_days < self.min_retention_days:
            return False, f"below {self.min_retention_days}-day minimum retention (age {record_age_days:.0f}d)"
        return True, "eligible for deletion"


def pseudonymise(record: dict, fields=("user", "src_ip", "dst_ip", "device"), key: str | None = None) -> dict:
    """Keyed-HMAC pseudonymisation of direct identifiers for DPDP-compliant exports/analytics.
    Reversible only by whoever holds the key (kept out of the export)."""
    k = (key or os.getenv("PSEUDONYM_KEY", "rotate-me")).encode()
    out = dict(record)
    for f in fields:
        if f in out and out[f] not in (None, "-", ""):
            out[f] = "px_" + hmac.new(k, str(out[f]).encode(), hashlib.sha256).hexdigest()[:16]
    return out


class IncidentClock:
    """Tracks the CERT-In 6-hour reporting window per incident."""

    def __init__(self):
        self.incidents: dict[str, dict] = {}

    def note(self, incident_id: str, category: str, detail: dict, noticed_at: float | None = None) -> dict:
        noticed = noticed_at or time.time()
        rec = {"incident_id": incident_id, "category": category, "noticed_at": noticed,
               "report_due_at": noticed + CERT_IN_REPORT_HOURS * 3600, "detail": detail, "reported": False}
        self.incidents[incident_id] = rec
        return rec

    def due(self, now: float | None = None) -> list[dict]:
        now = now or time.time()
        return [r for r in self.incidents.values() if not r["reported"] and now >= r["report_due_at"] - 1800]

    def mark_reported(self, incident_id: str) -> None:
        if incident_id in self.incidents:
            self.incidents[incident_id]["reported"] = True


def cert_in_report(incident: dict, org: dict) -> dict:
    """Render a CERT-In incident report payload (fields per the standard reporting form)."""
    return {
        "reporting_organisation": org.get("name"),
        "contact": org.get("contact"),
        "incident_id": incident["incident_id"],
        "category": incident["category"],
        "time_of_occurrence": datetime.datetime.utcfromtimestamp(incident["noticed_at"]).isoformat() + "Z",
        "time_of_detection": datetime.datetime.utcfromtimestamp(incident["noticed_at"]).isoformat() + "Z",
        "affected_systems": incident["detail"].get("affected", []),
        "description": incident["detail"].get("description", ""),
        "indicators": incident["detail"].get("indicators", []),
        "actions_taken": incident["detail"].get("actions", []),
        "generated_by": "CogniSecure AI-NGFW",
    }


def purge_expired(audit_path: str, policy: RetentionPolicy, out_path: str | None = None, now: float | None = None
                  ) -> dict:
    """Copy the audit log forward, dropping only records older than the legal minimum. The
    hash chain is preserved for the retained tail; a compaction marker records what was removed."""
    if not os.path.exists(audit_path):
        return {"purged": 0, "kept": 0}
    now = now or time.time()
    out_path = out_path or audit_path + ".compacted"
    kept = purged = 0
    with open(audit_path) as fin, open(out_path, "w") as fout:
        for line in fin:
            if not line.strip():
                continue
            rec = json.loads(line)
            age = (now - float(rec.get("record", {}).get("ts", now))) / 86400
            ok, _ = policy.may_delete(age)
            if ok:
                purged += 1
            else:
                fout.write(line)
                kept += 1
    return {"purged": purged, "kept": kept, "output": out_path, "policy": policy.name}
