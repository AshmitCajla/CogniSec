"""Outbound connectors that replace the prototype's in-memory stubs: ticketing (Jira /
ServiceNow / TheHive), chat approvals (Slack), and device-posture ingestion (MDM/EDR webhook).

All are optional and env-configured; with nothing configured they no-op, so the system still
runs fully offline. The pipeline calls the same small interface regardless of the backend.
"""
from __future__ import annotations

import json
import logging
import os
import urllib.request

log = logging.getLogger("ngfw.connectors")


def _post_json(url: str, body: dict, headers: dict | None = None, method: str = "POST") -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", **(headers or {})}, method=method)
    with urllib.request.urlopen(req, timeout=8) as r:
        raw = r.read()
        return json.loads(raw) if raw else {}


class Ticketing:
    """Creates incidents in the configured ITSM. Backend chosen by which env vars are set."""

    def __init__(self):
        self.backend = ("jira" if os.getenv("JIRA_URL") else "servicenow" if os.getenv("SERVICENOW_URL")
                        else "thehive" if os.getenv("THEHIVE_URL") else None)

    def create(self, title: str, description: str, priority: str, meta: dict) -> dict:
        if self.backend == "jira":
            pr = {"P1": "Highest", "P2": "High", "P3": "Medium"}.get(priority, "Medium")
            return _post_json(f"{os.environ['JIRA_URL']}/rest/api/2/issue",
                              {"fields": {"project": {"key": os.getenv("JIRA_PROJECT", "SEC")},
                                          "summary": title, "description": description,
                                          "issuetype": {"name": "Incident"}, "priority": {"name": pr}}},
                              {"Authorization": f"Bearer {os.environ['JIRA_TOKEN']}"})
        if self.backend == "servicenow":
            return _post_json(f"{os.environ['SERVICENOW_URL']}/api/now/table/incident",
                              {"short_description": title, "description": description,
                               "urgency": {"P1": "1", "P2": "2"}.get(priority, "3")},
                              {"Authorization": f"Bearer {os.environ['SERVICENOW_TOKEN']}"})
        if self.backend == "thehive":
            return _post_json(f"{os.environ['THEHIVE_URL']}/api/case",
                              {"title": title, "description": description,
                               "severity": {"P1": 3, "P2": 2}.get(priority, 1), "tags": ["cognisecure"]},
                              {"Authorization": f"Bearer {os.environ['THEHIVE_KEY']}"})
        return {"backend": "none", "would_create": {"title": title, "priority": priority}}


class SlackApprovals:
    """Posts an interactive approval request for a destructive action; the button callback
    hits the API's /api/v1/approvals/{id}/approve endpoint."""

    def __init__(self):
        self.webhook = os.getenv("SLACK_WEBHOOK_URL")
        self.approve_base = os.getenv("PUBLIC_API_URL", "")

    def request_approval(self, action_id: str, action: str, event: dict) -> bool:
        if not self.webhook:
            return False
        text = (f":rotating_light: *Approval needed* — `{action}` on "
                f"`{event.get('src_ip')}` (user {event.get('user')}, {event.get('label')} "
                f"confidence {event.get('confidence')}). Approve: {self.approve_base}/api/v1/approvals/{action_id}/approve")
        try:
            _post_json(self.webhook, {"text": text})
            return True
        except Exception as e:
            log.warning("slack approval post failed: %s", e)
            return False

    def notify(self, text: str) -> None:
        if self.webhook:
            try:
                _post_json(self.webhook, {"text": text})
            except Exception:
                pass


class PostureFeed:
    """Ingests device-posture from an MDM/EDR (Intune, CrowdStrike, Wazuh) via webhook into the
    UEBA device_posture table, so Zero Trust decisions use real posture instead of random flags."""

    def __init__(self, ueba):
        self.ueba = ueba

    def update(self, device: str, compliant: bool, issue: str | None = None, source: str = "webhook") -> None:
        self.ueba.device_posture[device] = {"compliant": compliant, "issue": issue, "source": source}

    def bulk(self, records: list[dict]) -> int:
        for r in records:
            self.update(r["device"], bool(r.get("compliant", True)), r.get("issue"), r.get("source", "mdm"))
        return len(records)
