"""Prometheus metrics and structured JSON logging.

Exposes a /metrics endpoint (scraped by Prometheus) with the signals an SRE actually needs:
flows processed, detections by class and severity, enforcement actions, per-stage latency,
playbook runs and duration, active rules/sessions, and model drift indicators.
"""
from __future__ import annotations

import json
import logging
import sys
import time

from prometheus_client import Counter, Gauge, Histogram

FLOWS = Counter("cs_flows_total", "Flows processed", ["result"])
DETECTIONS = Counter("cs_detections_total", "Detections", ["label", "severity"])
ACTIONS = Counter("cs_actions_total", "Enforcement actions", ["action"])
PLAYBOOKS = Counter("cs_playbooks_total", "SOAR playbook runs", ["playbook", "severity"])
LATENCY = Histogram("cs_pipeline_latency_ms", "Per-flow pipeline latency (ms)",
                    buckets=(0.5, 1, 2, 5, 10, 25, 50, 100, 250))
INFER_LATENCY = Histogram("cs_inference_latency_ms", "Model inference latency (ms)",
                          buckets=(0.2, 0.5, 1, 2, 5, 10, 25))
ACTIVE_RULES = Gauge("cs_active_rules", "Active firewall rules")
ACTIVE_SESSIONS = Gauge("cs_active_sessions", "Active Zero Trust sessions")
RISK = Gauge("cs_max_entity_risk", "Highest current UEBA risk score")
DRIFT = Gauge("cs_feature_drift_psi", "Population Stability Index vs training baseline", ["feature"])
DRIFTED = Gauge("cs_drifted_features", "Model inputs whose distribution has drifted from training")
ENFORCEMENT_LIVE = Gauge("cs_enforcement_live", "1 if rules are applied to the kernel")
ENFORCEMENT_EXPECTED = Gauge("cs_enforcement_expected", "1 if this deployment is configured to enforce")
ENFORCEMENT_HEALTHY = Gauge("cs_enforcement_healthy", "1 if the kernel and saved state match the desired rules")
RULES_NOT_ENFORCED = Gauge("cs_rules_not_enforced", "Desired rules missing from the kernel while enforcing")
DRIFT_REPAIRS = Gauge("cs_kernel_repairs", "Times outside changes to our kernel rules were repaired")
READY = Gauge("cs_ready", "1 if every readiness check passes")
MODEL_ERRORS = Gauge("cs_model_errors", "Failed model predictions since start")
PENDING = Gauge("cs_pending_approvals", "Automated actions waiting for a person")
STALE_SENSORS = Gauge("cs_sensors_stale", "Sensors that have not reported for 30 seconds")
UNINSPECTED = Gauge("cs_overload_packets", "Packets that sensors let through uninspected because of overload, since each started")
INCOMPLETE = Gauge("cs_incomplete_responses", "Recent responses that failed, were partly done or were interrupted")
AUDIT_HEALTHY = Gauge("cs_audit_healthy", "1 if the audit log can be written and has lost nothing")
BENIGN_RATE = Gauge("cs_benign_fraction_window", "Fraction of recent flows scored benign")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        base = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)),
                "level": record.levelname, "logger": record.name, "msg": record.getMessage()}
        if record.exc_info:
            base["exc"] = self.formatException(record.exc_info)
        for k, v in getattr(record, "extra_fields", {}).items():
            base[k] = v
        return json.dumps(base, default=str)


def configure_logging(json_logs: bool = True, level: str = "INFO") -> None:
    h = logging.StreamHandler(sys.stdout)
    if json_logs:
        h.setFormatter(JsonFormatter())
    else:
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    root = logging.getLogger()
    root.handlers[:] = [h]
    root.setLevel(level)


def record_event(ev: dict) -> None:
    """Fold a pipeline event into the metrics."""
    t = ev.get("type")
    if t == "flow":
        label = ev.get("label", "BENIGN")
        if label in ("BENIGN", "RULE_MATCH"):
            FLOWS.labels(result=label.lower()).inc()
        else:
            FLOWS.labels(result="threat").inc()
            DETECTIONS.labels(label=label, severity=ev.get("severity", "unknown")).inc()
        if ev.get("action"):
            ACTIONS.labels(action=ev["action"]).inc()
        if "latency_ms" in ev:
            LATENCY.observe(ev["latency_ms"])
        if ev.get("playbook"):
            pb = ev["playbook"]
            PLAYBOOKS.labels(playbook=pb["id"], severity=ev.get("severity", "unknown")).inc()
