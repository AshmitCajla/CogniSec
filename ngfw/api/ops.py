"""Operations endpoints: system health, emergency stop, backups, logs, alerts and the model."""
from __future__ import annotations

import logging
import os
import platform
import resource
import shutil
import socket
import sys
import time
from collections import deque

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from .. import __version__, backup
from ..models.integrity import MANIFEST, manifest_digest
from ..security.auth import auth_enabled, live_enforcement, require, validate_startup
from ..soar.playbooks import PLAYBOOK_BY_LABEL

# Configuration shown in the console. Values of secrets are never returned, only whether they are set.
SETTINGS = ["NGFW_ENV", "NGFW_BACKEND", "NGFW_EXECUTE", "NGFW_FW_MODE", "NGFW_MGMT_CIDRS", "NGFW_MODE", "NGFW_ML_ENFORCE", "NGFW_ML_ENFORCE_SCOPE",
            "NGFW_SEGMENTATION", "NGFW_STATE", "NGFW_STATE_PATH", "NGFW_AUDIT", "NGFW_DATAPLANE",
            "NGFW_PROTECTED_CIDRS", "NGFW_ALLOWLIST_IPS", "NGFW_SESSION_TTL", "NGFW_SESSION_IDLE",
            "NGFW_REQUIRE_MFA", "NGFW_MAX_SESSIONS", "NGFW_ANTISPOOF", "NGFW_INLINE_MAX_PPS",
            "NGFW_MAX_INFLIGHT", "NGFW_MODEL_DIGEST", "NGFW_DETECTOR", "NGFW_POSTURE_MAX_AGE",
            "NGFW_BACKUP_EVERY_H", "NGFW_BACKUP_KEEP", "NGFW_TLS_CERT_FILE", "NGFW_MIN_FREE_MB", "CORS_ORIGINS", "AUTH_DISABLED", "SIM_AUTOSTART"]
SECRETS = ["NGFW_MFA_KEY", "JWT_SECRET", "JWT_SECRET_PREVIOUS", "NGFW_AUDIT_KEY", "BOOTSTRAP_ADMIN", "NGFW_PEP_TOKEN",
           "NGFW_METRICS_TOKEN", "SPLUNK_HEC_TOKEN", "ELASTIC_API_KEY", "SENTINEL_SHARED_KEY", "MISP_KEY"]
ALERT_STATES = ("new", "investigating", "resolved", "false_positive")


# Request models must be at module level, or FastAPI cannot resolve their annotations.
class Confirm(BaseModel):
    confirm: str = Field(max_length=32)


class AlertPatch(BaseModel):
    status: str = Field(max_length=32)
    note: str = Field("", max_length=1000)


class RingLog(logging.Handler):
    """Keeps recent service log lines in memory for the console."""

    def __init__(self, size: int = 1000):
        super().__init__()
        self.lines: deque = deque(maxlen=size)

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append({"ts": record.created, "level": record.levelname, "logger": record.name,
                           "message": record.getMessage()[:2000]})


ring = RingLog()


def _memory_used() -> int:
    try:                                    # current usage on Linux
        with open("/proc/self/statm") as f:
            return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
    except OSError:                         # peak usage elsewhere
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return peak if sys.platform == "darwin" else peak * 1024


def make_router(ngfw, state: dict, model_dir: str, policy_path: str, readiness) -> APIRouter:
    r = APIRouter(prefix="/api/v1")

    def backup_dir() -> str:
        return os.getenv("NGFW_BACKUP_DIR") or os.path.join(os.path.dirname(os.path.abspath(ngfw().audit.path)),
                                                            "backups")

    # ---------------------------------------------------------------- system
    @r.get("/system/status", tags=["system"])
    def status() -> dict:
        n = ngfw()
        disk = shutil.disk_usage(os.path.dirname(os.path.abspath(n.audit.path)))
        load = os.getloadavg()
        return {"version": __version__, "environment": os.getenv("NGFW_ENV", "dev"), "auth_enabled": auth_enabled(),
                "uptime_s": round(time.time() - n.started), "checks": readiness(),
                "housekeeping_error": state.get("housekeeping_error"), "audit": n.audit.status(),
                "sensors": n.sensor_status(),
                "maintenance": state["maintenance"].status() if "maintenance" in state else None,
                "host": {"platform": platform.platform(), "cpus": os.cpu_count(), "load_1m": round(load[0], 2),
                         "process_memory_bytes": _memory_used(),
                         "disk_total_bytes": disk.total, "disk_free_bytes": disk.free},
                "state_backend": os.getenv("NGFW_STATE", "memory"), "firewall": n.fw.status(),
                "siem": {"enabled": n.siem.enabled, "sent": n.siem.sent, "errors": n.siem.errors}}

    @r.get("/system/interfaces", tags=["system"])
    def interfaces(_=Depends(require("analyst"))) -> list[dict]:
        out = []
        for index, name in socket.if_nameindex():
            item = {"index": index, "name": name}
            for key, rel in (("state", "operstate"), ("rx_bytes", "statistics/rx_bytes"),
                             ("tx_bytes", "statistics/tx_bytes")):
                try:
                    with open(f"/sys/class/net/{name}/{rel}") as f:
                        v = f.read().strip()
                    item[key] = int(v) if v.isdigit() else v
                except OSError:
                    item[key] = None        # only Linux provides these
            out.append(item)
        return out

    @r.get("/system/config", tags=["system"])
    def config(_=Depends(require("admin"))) -> dict:
        return {"settings": {k: os.getenv(k) for k in SETTINGS},
                "secrets": {k: bool(os.getenv(k)) for k in SECRETS},
                "problems": validate_startup(), "live_enforcement": live_enforcement(),
                "note": "Settings come from the environment. Change them with the setup tool, then restart."}

    @r.get("/system/logs", tags=["system"])
    def logs(limit: int = Query(200, ge=1, le=1000), level: str = Query("", max_length=10),
             _=Depends(require("admin"))) -> list[dict]:
        rows = [x for x in list(ring.lines) if not level or x["level"] == level.upper()]
        return rows[-limit:][::-1]

    @r.get("/system/backups", tags=["system"])
    def backups(_=Depends(require("admin"))) -> list[dict]:
        return backup.listing(backup_dir())

    @r.post("/system/backups", tags=["system"])
    def backup_now(principal=Depends(require("admin"))) -> dict:
        n = ngfw()
        try:
            path = backup.create(state["store"], n.audit, policy_path, backup_dir())
        except backup.BackupError as e:
            raise HTTPException(409, str(e)) from e
        name = os.path.basename(path)
        n.record_admin(principal.subject, "BACKUP_CREATE", f"{principal.subject} created {name}")
        return {"name": name, "size": os.path.getsize(path), "verified": True}

    @r.get("/system/backups/{name}", tags=["system"])
    def backup_download(name: str, principal=Depends(require("admin"))) -> FileResponse:
        path = os.path.join(backup_dir(), name)
        if not backup.NAME.fullmatch(name) or not os.path.isfile(path):
            raise HTTPException(404, "backup not found")
        ngfw().record_admin(principal.subject, "BACKUP_DOWNLOAD", f"{principal.subject} downloaded {name}", "high")
        return FileResponse(path, filename=name, media_type="application/gzip")

    @r.post("/firewall/emergency-stop", tags=["firewall"])
    def emergency_stop(principal=Depends(require("admin"))) -> dict:
        n = ngfw()
        try:
            n.fw.emergency_disable()
        finally:        # record the attempt even if the kernel refused it
            n.record_admin(principal.subject, "EMERGENCY_STOP",
                           f"{principal.subject} used the emergency stop: {n.fw.kernel_error or 'rules removed'}",
                           "critical")
        return n.fw.status()

    @r.post("/firewall/resume", tags=["firewall"])
    def resume(c: Confirm, principal=Depends(require("admin"))) -> dict:
        if c.confirm != "RESUME":
            raise HTTPException(422, 'send {"confirm": "RESUME"} to apply the current rules again')
        n = ngfw()
        n.fw.resume()
        n.record_admin(principal.subject, "ENFORCEMENT_RESUME", f"{principal.subject} resumed enforcement", "high")
        return n.fw.status()

    # ---------------------------------------------------------------- alerts
    @r.get("/alerts", tags=["alerts"])
    def alerts(q: str = Query("", max_length=200), severity: str = Query("", max_length=16),
               label: str = Query("", max_length=32), status: str = Query("", max_length=32),
               limit: int = Query(200, ge=1, le=1000)) -> list[dict]:
        """Threat events from the audit log, so they survive restarts, with investigation status."""
        n = ngfw()
        cases = {c["flow_id"]: c for c in n.store.hvals("alert_cases")}
        out = []
        for ev in n.audit.search(q, "flow", 10000):
            case = cases.get(ev.get("flow_id"))
            current = case["status"] if case else "new"
            if ev.get("label") in (None, "BENIGN", "RULE_MATCH") or (severity and ev.get("severity") != severity) \
                    or (label and ev.get("label") != label) or (status and current != status):
                continue
            pb = PLAYBOOK_BY_LABEL.get(ev["label"])
            out.append({**ev, "status": current, "history": case["history"] if case else [],
                        "recommended_response": pb.description if pb else
                        "Review the source, then block or isolate it if the activity is not expected."})
            if len(out) >= limit:
                break
        return out

    @r.put("/alerts/{flow_id}", tags=["alerts"])
    def update_alert(flow_id: str, p: AlertPatch, principal=Depends(require("analyst"))) -> dict:
        if p.status not in ALERT_STATES:
            raise HTTPException(422, f"status must be one of {', '.join(ALERT_STATES)}")
        n = ngfw()
        if not n.audit.find("flow_id", flow_id):
            raise HTTPException(404, "alert not found")
        with n.lock:
            case = n.store.hget("alert_cases", flow_id) or {"flow_id": flow_id, "history": []}
            case["status"] = p.status
            case["history"] = [*case["history"][-99:], {"ts": time.time(), "by": principal.subject,
                                                        "status": p.status, "note": p.note}]
            n.store.hset("alert_cases", flow_id, case)
        n.record_admin(principal.subject, "ALERT_UPDATE", f"{principal.subject} set {flow_id} to {p.status}",
                       alert_id=flow_id)
        return case

    # ---------------------------------------------------------------- model
    @r.get("/model/status", tags=["detection"])
    def model_status() -> dict:
        n = ngfw()
        s = n.summary()
        return {"version": n.engine.manifest.get("model_version"), "created": n.engine.manifest.get("created"),
                "verified_files": len(n.engine.manifest.get("files", {})),
                "manifest_digest": manifest_digest(model_dir) if os.path.exists(os.path.join(model_dir, MANIFEST))
                else None, "digest_pinned": bool(os.getenv("NGFW_MODEL_DIGEST")),
                "kind": "flow" if n.flow_model else "ensemble",
                "trained_classes": getattr(n.engine, "trained_classes", None),
                "enforcement_allowed": bool(n.safety and n.safety.ml_trusted),
                "enforcement_scope": [str(x) for x in n.safety.ml_scope] if n.safety else [],
                **{k: n.engine.metrics.get(k, {}) for k in ("external_test", "external_test_cold", "test_mixed",
                                                            "test_cold")},
                "members": n.engine.members, "threshold": n.engine.threshold,
                "anomaly_ratio": n.engine.anomaly_ratio, "errors": s["model_errors"],
                "latency_ms_p50": s["latency_ms_p50"], "latency_ms_p99": s["latency_ms_p99"],
                "class_counts": s["class_counts"], "confidence_histogram": n.confidence_histogram(),
                "evaluation": n.engine.metrics.get("test", {}), "dataset": n.engine.metrics.get("dataset", {}),
                "drift": n.drift_report()}

    return r
