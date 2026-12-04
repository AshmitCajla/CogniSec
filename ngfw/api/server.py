"""REST + WebSocket API (FastAPI) and static hosting of the SOC dashboard.

  uvicorn ngfw.api.server:app --host 0.0.0.0 --port 8000
  open http://localhost:8000   (interactive API docs at /docs)
"""
from __future__ import annotations

import asyncio
import csv
import io
import ipaddress
import json
import logging
import math
import os
import threading
import time

import numpy as np
import pandas as pd
from collections import Counter
from contextlib import asynccontextmanager
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from ..audit import AuditLog
from ..data.features import INPUTS as LIVE_INPUTS
from ..data.schema import SEQ_CHANNELS, SEQ_LEN, TABULAR_FEATURES
from .. import __version__
from ..firewall.enforcer import Rule, RuleError
from ..firewall.nft import EnforcementError
from ..firewall.pipeline import NGFW
from ..firewall.states import DECISIONS, FROM_ENFORCEMENT, RULE_STATES, TRANSITIONS
from ..integrations import ext_authz
from ..integrations.threatintel import ThreatIntel
from ..maintenance import Maintenance, settings as maintenance_settings
from ..models.flow_engine import bundled_model, load_engine
from ..security.auth import (COOKIE, AuthError, Identity, auth_enabled, authenticate, check_password_policy,
                             current_principal, is_prod, require, require_ingest, set_identity, validate_startup)
from ..security import mfa
from ..security.middleware import AuthMiddleware, HardeningMiddleware
from ..security.ratelimit import RateLimitMiddleware
from .loadshed import LoadShedMiddleware
from .ops import make_router, ring
from ..simulator import CAMPAIGNS, Simulator
from ..soar.playbooks import PLAYBOOKS
from ..soar.safety import Guardrails, SafetyController
from ..state.store import make_store
from ..zerotrust.pdp import AccessRequest, PolicyError

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

POLICY = os.getenv("NGFW_POLICY", os.path.join(ROOT, "config", "policy.yaml"))
AUDIT = os.getenv("NGFW_AUDIT", os.path.join(ROOT, "artifacts", "audit.jsonl"))
DASHBOARD = os.path.join(ROOT, "dashboard", "dist")


MODEL_DIR = bundled_model()

from ..mlops.metrics import configure_logging  # noqa: E402
configure_logging(json_logs=os.getenv("JSON_LOGS", "0") == "1", level=os.getenv("LOG_LEVEL", "INFO"))
logging.getLogger().addHandler(ring)      # recent log lines for the console
log = logging.getLogger("ngfw.api")

HOUSEKEEPING_SECONDS = 2.0
state: dict = {}
_init_lock = threading.Lock()
_stop = threading.Event()


def _housekeeping_loop() -> None:
    """Expire rules and sessions, repair the kernel, and save state. Never depends on traffic."""
    while not _stop.wait(HOUSEKEEPING_SECONDS):
        n = state.get("ngfw")
        if n is None:
            continue
        try:
            n.housekeeping()
            state["housekeeping_error"] = None
        except Exception as e:      # keep trying; readiness reports it
            state["housekeeping_error"] = f"{type(e).__name__}: {e}"
            log.exception("housekeeping failed")


@asynccontextmanager
async def _lifespan(_app):
    problems = validate_startup()
    if problems:
        for p in problems:
            log.error("startup refused: %s", p)
        raise RuntimeError("insecure configuration: " + "; ".join(problems))
    if not auth_enabled():
        log.warning("AUTH IS DISABLED (AUTH_DISABLED=1): anyone who can reach this API has admin. "
                    "This is for local demos only.")
    maintenance_settings()      # a bad setting stops startup, with a clear message
    try:
        n = ngfw()
        state["maintenance"] = Maintenance(
            n, state["store"], POLICY, lambda: os.getenv("NGFW_BACKUP_DIR") or os.path.join(
                os.path.dirname(os.path.abspath(n.audit.path)), "backups"))
        state["maintenance"].start()
    except HTTPException as e:
        log.error("started without detection: %s", e.detail)
    _stop.clear()
    worker = threading.Thread(target=_housekeeping_loop, name="housekeeping", daemon=True)
    worker.start()
    yield
    _stop.set()
    worker.join(timeout=15)
    if "maintenance" in state:
        state["maintenance"].close()
    if "sim" in state:
        state["sim"].stop()
    if "ngfw" in state and state["store"] is not None:
        state["store"].hset("ueba", "snapshot", state["ngfw"].ueba.snapshot())
    if "ngfw" in state and not state["ngfw"].siem.flush(10):     # the last alerts and audit events of a run
        log.warning("SIEM: some events were not delivered before shutdown")
    # Kernel rules are left in place on purpose: a restart must not open the firewall.


app = FastAPI(title="CogniSecure AI-NGFW API", version=__version__, lifespan=_lifespan,
              description="AI-driven Next-Generation Firewall with Zero Trust enforcement")


@app.exception_handler(RuleError)
@app.exception_handler(AuthError)
@app.exception_handler(PolicyError)
@app.exception_handler(mfa.MfaError)
async def _bad_request(_req, exc):
    return JSONResponse({"detail": str(exc)}, status_code=422)


@app.exception_handler(RequestValidationError)
async def _invalid(_req, exc):
    # Never echo the submitted value: it may be a password, or a number JSON cannot represent.
    return JSONResponse({"detail": [{"loc": list(e["loc"]), "msg": e["msg"], "type": e["type"]}
                                    for e in exc.errors()]}, status_code=422)


@app.exception_handler(EnforcementError)
async def _not_enforced(_req, exc):
    log.error("operator change not enforced: %s", exc)
    return JSONResponse({"detail": f"The firewall rejected this change, so it was not applied: {exc}"},
                        status_code=502)


def ngfw() -> NGFW:
    if "ngfw" in state:
        return state["ngfw"]
    with _init_lock:
        return _build()


def _build() -> NGFW:
    if "identity" not in state:     # signing in must work even when the model is missing
        state["store"] = make_store(os.getenv("NGFW_STATE", "memory"))
        state["identity"] = Identity(store=state["store"])
        set_identity(state["identity"])
    if "ngfw" not in state:
        if not os.path.exists(os.path.join(MODEL_DIR, "MANIFEST.json")):
            raise HTTPException(503, f"No trained model in {MODEL_DIR}. See docs/REPRODUCIBILITY_GUIDE.md")
        eng = load_engine(MODEL_DIR)
        store = state["store"]
        safety = SafetyController(mode=os.getenv("NGFW_MODE", "assisted"), guardrails=Guardrails.from_env(), store=store,
                                  ml_trusted=os.getenv("NGFW_ML_ENFORCE", "0") == "1",
                                  ml_scope=os.getenv("NGFW_ML_ENFORCE_SCOPE", ""))
        intel = ThreatIntel(store=store)
        if os.getenv("INTEL_STATIC") or os.getenv("TAXII_URL") or os.getenv("MISP_URL"):
            intel.start()
        n = NGFW(eng, POLICY, AUDIT, rl_path=os.path.join(MODEL_DIR, "rl_policy.pt"),
                 backend=os.getenv("NGFW_BACKEND", "dryrun"),
                 segmentation_mode=os.getenv("NGFW_SEGMENTATION", "monitor"),
                 store=store, safety=safety, metrics=True, intel=intel, strict_identity=auth_enabled(),
                 model_dir=MODEL_DIR)
        state["sim"] = Simulator(n, rate=float(os.getenv("SIM_RATE", "25")))
        state["ngfw"] = n
        if os.getenv("SIM_AUTOSTART", "0") == "1" and simulator_allowed():
            state["sim"].start()
    return state["ngfw"]


def simulator_allowed() -> bool:
    """Synthetic traffic must never mix with real monitoring or drive real firewall rules. The flow
    model is not trained on it either, so its verdicts there would mean nothing."""
    n = state.get("ngfw")
    return not is_prod() and not (n and (n.fw.live or n.flow_model))


# Added last runs first: limits and headers, rate limit, authentication, then load shedding.
app.add_middleware(LoadShedMiddleware)
app.add_middleware(AuthMiddleware)
app.add_middleware(RateLimitMiddleware)
_origins = [o.strip() for o in os.getenv("CORS_ORIGINS", "").split(",") if o.strip() and o.strip() != "*"]
if _origins:        # same-origin only unless specific origins are configured
    app.add_middleware(CORSMiddleware, allow_origins=_origins, allow_credentials=True,
                       allow_methods=["GET", "POST", "PUT", "DELETE"],
                       allow_headers=["Content-Type", "Authorization", "X-API-Key", "X-CogniSecure"])
app.add_middleware(HardeningMiddleware)
ext_authz.install(app, ngfw)


# ------------------------------------------------------------------ schemas
# Input hardening: bounds so a malformed/oversized payload cannot exhaust firewall memory.
MAX_FLOWS_PER_REQUEST = 1000
MAX_SEQ_LEN = 4096          # packet_sizes / packet_iats_ms are truncated to SEQ_LEN anyway
MAX_FEATURES = 256
MAX_STR = 256               # ip/user/device/flow_id length cap


ACCEPTED_FEATURES = LIVE_INPUTS | set(TABULAR_FEATURES)


class FlowIn(BaseModel):
    flow_id: str | None = Field(None, max_length=MAX_STR)
    src_ip: str = Field(max_length=MAX_STR)
    dst_ip: str = Field(max_length=MAX_STR)
    dst_port: int = Field(ge=0, le=65535)
    user: str = Field("-", max_length=MAX_STR)
    device: str | None = Field(None, max_length=MAX_STR)
    ts: float | None = None
    features: dict[str, float] = Field(default_factory=dict, description=f"any of {sorted(LIVE_INPUTS | set(TABULAR_FEATURES))}")
    packet_sizes: list[float] | None = Field(None, max_length=MAX_SEQ_LEN,
                                             description="signed sizes of first packets (+client, -server)")
    packet_iats_ms: list[float] | None = Field(None, max_length=MAX_SEQ_LEN)
    outcome: Literal["established", "empty", "refused", "unanswered", "half_open", "answered", "one_way"] | None = None
    dns_query: str | None = Field(None, max_length=255)
    dns_queries: list[tuple[float, Annotated[str, Field(max_length=255)]]] | None = Field(
        None, max_length=256, description="every distinct DNS name the flow asked, as (time, name)")
    turns: int | None = Field(None, ge=0, le=10**9, description="requests on the connection: times the client sent "
                                                                "data after the server had")
    partial: bool = Field(False, description="the sensor was overloaded and saw only part of this flow")

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def _ip(cls, v: str) -> str:
        try:
            a = ipaddress.ip_address(v)
        except ValueError:
            raise ValueError("must be a valid IP address") from None
        if getattr(a, "scope_id", None):
            raise ValueError("must not contain a zone id")
        return str(getattr(a, "ipv4_mapped", None) or a)

    @field_validator("packet_sizes", "packet_iats_ms")
    @classmethod
    def _finite(cls, v):
        if v is not None and not all(math.isfinite(x) and abs(x) < 1e12 for x in v):
            raise ValueError("values must be finite")
        return v

    @field_validator("packet_iats_ms")
    @classmethod
    def _not_negative(cls, v):
        if v is not None and any(x < 0 for x in v):
            raise ValueError("inter-arrival times cannot be negative")
        return v

    @field_validator("ts")
    @classmethod
    def _recent(cls, v):
        if v is not None and not (math.isfinite(v) and 0 <= v <= time.time() + 300):
            raise ValueError("timestamp is invalid or in the future")
        return v

    @field_validator("features")
    @classmethod
    def _cap_features(cls, v: dict[str, float]) -> dict[str, float]:
        if len(v) > MAX_FEATURES:
            raise ValueError(f"too many features (max {MAX_FEATURES})")
        if not all(math.isfinite(x) for x in v.values()):
            raise ValueError("feature values must be finite")
        return v


class AccessIn(BaseModel):
    user: str = Field(max_length=MAX_STR)
    role: str = Field("", max_length=64, description="ignored when authentication is on")
    device: str = Field(max_length=MAX_STR)
    resource: str = Field(max_length=MAX_STR)
    action: str = Field("read", max_length=32)
    mfa_passed: bool = False
    src_ip: str | None = None


class JITIn(BaseModel):
    user: str = Field(max_length=MAX_STR)
    role: str = Field("", max_length=64, description="ignored when authentication is on")
    resource: str = Field(max_length=MAX_STR)
    actions: list[str] = Field(min_length=1, max_length=16)
    justification: str = Field(min_length=3, max_length=500)
    minutes: int = Field(30, ge=1, le=1440)


class RuleIn(BaseModel):
    action: str
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    proto: str | None = None
    reason: str = Field("manual", max_length=500)
    ttl_seconds: int | None = 3600


# ------------------------------------------------------------------ flows
@app.post("/api/v1/flows", tags=["detection"])
def ingest(flows: list[FlowIn], principal=Depends(require_ingest)) -> list[dict]:
    """Score flows (e.g. from a Zeek/CICFlowMeter exporter or the pcap extractor)."""
    if len(flows) > MAX_FLOWS_PER_REQUEST:
        raise HTTPException(status_code=413, detail=f"too many flows (max {MAX_FLOWS_PER_REQUEST} per request)")
    rows, seqs = [], np.zeros((len(flows), SEQ_LEN, SEQ_CHANNELS), np.float32)
    for i, f in enumerate(flows):
        known = {k: v for k, v in f.features.items() if k in ACCEPTED_FEATURES}
        rows.append({**known, "flow_id": f.flow_id or f"api-{int(time.time() * 1e6)}-{i}", "src_ip": f.src_ip,
                     "dst_ip": f.dst_ip, "dst_port": f.dst_port, "user": f.user, "device": f.device or f.src_ip,
                     "ts": f.ts or time.time(), "outcome": f.outcome, "dns_query": f.dns_query, "partial": f.partial,
                     "dns_queries": [list(q) for q in f.dns_queries] if f.dns_queries else None, "turns": f.turns})
        if f.packet_sizes:
            k = min(SEQ_LEN, len(f.packet_sizes))
            seqs[i, :k, 0] = np.array(f.packet_sizes[:k]) / 1500.0
            if f.packet_iats_ms:
                m = min(k, len(f.packet_iats_ms))
                seqs[i, :m, 1] = np.log1p(np.array(f.packet_iats_ms[:m])) / 10.0
    return ngfw().process(pd.DataFrame(rows), seqs)


class InlineDecision(BaseModel):
    ts: float = Field(ge=0)
    src_ip: str = Field(max_length=64)
    action: Literal["BLOCK", "RATE_LIMIT", "ISOLATE", "MONITOR"]
    label: Literal["PORTSCAN", "DDOS", "DOS", "BRUTEFORCE", "DNS_TUNNEL"]
    detector: str = Field(pattern=r"^[a-z_]{1,32}$")
    reason: str = Field(max_length=500)
    enforcement: Literal["enforced", "simulated", "failed", "suppressed", "alert_only", "awaiting_approval"]
    rule_id: str | None = Field(None, pattern=r"^r-[0-9a-f]{8,32}$")
    detail: str | None = Field(None, max_length=300)

    _ip = field_validator("src_ip")(FlowIn._ip.__func__)
    _ts = field_validator("ts")(FlowIn._recent.__func__)


class Observation(BaseModel):
    kind: Literal["stalled", "icmp", "odd_flags", "reset_probes"]
    src_ip: str = Field(max_length=64)
    dst_ip: str | None = Field(None, max_length=64)
    dst_port: int | None = Field(None, ge=0, le=65535)
    count: int = Field(ge=0, le=10**9)
    seconds: float = Field(ge=0.1, le=3600)

    _ip = field_validator("src_ip")(FlowIn._ip.__func__)

    @field_validator("dst_ip")
    @classmethod
    def _dst(cls, v):
        return None if v is None else FlowIn._ip(v)


class SensorReport(BaseModel):
    sensor: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
    kind: Literal["inline", "capture"]
    stats: dict[Annotated[str, Field(pattern=r"^[a-z_]{1,40}$")], Annotated[int, Field(ge=0, le=2**62)]] = Field(
        default_factory=dict, max_length=40)
    events: list[InlineDecision] = Field(default_factory=list, max_length=500)
    observations: list[Observation] = Field(default_factory=list, max_length=200)


@app.post("/api/v1/sensor/report", tags=["detection"])
def sensor_report(r: SensorReport, principal=Depends(require_ingest)) -> dict:
    """Sensor health, in-path decisions, and what the sensor saw on open connections. Reported
    decisions change nothing. Observations go through the same rules and guardrails as flows."""
    if principal.kind != "service":
        raise HTTPException(403, "only a sensor's API key can send sensor reports")
    if r.kind != "inline" and r.events:
        raise HTTPException(422, "only an inline sensor can report decisions")
    ngfw().record_sensor(principal.subject, r.sensor, r.kind, r.stats, [e.model_dump() for e in r.events],
                         [o.model_dump() for o in r.observations])
    return {"accepted": len(r.events)}


@app.get("/api/v1/sensors", tags=["detection"])
def sensors() -> list[dict]:
    return ngfw().sensor_status()


@app.get("/api/v1/summary", tags=["dashboard"])
def summary() -> dict:
    n = ngfw()
    s = n.summary()
    s["simulator"] = {"running": state["sim"].running, "campaign": state["sim"].current,
                      "queued_attack_flows": len(state["sim"].queue)}
    s["model"] = {"threshold": n.engine.threshold, "members": n.engine.members,
                  "test": {k: n.engine.metrics.get("test", {}).get(k) for k in
                           ("accuracy", "macro_f1", "false_positive_rate", "detection_rate")}}
    s["safety_mode"] = n.safety.mode if n.safety else "off"
    s["ml_enforcement"] = bool(n.safety and n.safety.ml_trusted)
    s["intel_blocks"] = n.stats.get("intel_blocks", 0)
    s["pending_approvals"] = len(n.safety.list_pending()) if n.safety else 0
    s["state_backend"] = os.getenv("NGFW_STATE", "memory")
    return s


@app.get("/api/v1/events", tags=["dashboard"])
def events(since: int = 0, limit: int = Query(200, ge=1, le=2000), only_threats: bool = False) -> list[dict]:
    evs = [e for e in list(ngfw().events) if e["seq"] > since]
    if only_threats:
        evs = [e for e in evs if e.get("type") != "flow" or e.get("label") not in ("BENIGN",)]
    return evs[-limit:]


@app.get("/api/v1/timeline", tags=["dashboard"])
def timeline(minutes: int = Query(30, ge=1, le=1440)) -> list[dict]:
    return ngfw().timeline_series(minutes)


@app.get("/api/v1/heatmap", tags=["dashboard"])
def heatmap() -> list[dict]:
    return ngfw().heatmap()


@app.get("/api/v1/topology", tags=["dashboard"])
def topology(limit: int = Query(150, ge=1, le=1000)) -> dict:
    return ngfw().topology(limit)


@app.get("/api/v1/analytics", tags=["dashboard"])
def analytics(hours: int = Query(24, ge=1, le=168), sources: int = Query(12, ge=1, le=50),
              devices: int = Query(8, ge=1, le=30), edges: int = Query(120, ge=1, le=500)) -> dict:
    """Threat heatmaps (type and source by time), the gateway topology and per-device risk timelines."""
    from .analytics import build
    return build(ngfw(), hours, sources, devices, edges)


@app.get("/api/v1/theatre", tags=["dashboard"])
def theatre(principal=Depends(current_principal)) -> dict:
    """The story of each recent attack, stage by stage, for the presenter view."""
    from .theatre import build
    return build(ngfw(), principal.role in ("analyst", "admin"))


@app.get("/api/v1/model", tags=["detection"])
def model_info() -> dict:
    return ngfw().engine.metrics


# ------------------------------------------------------------------ firewall rules
@app.get("/api/v1/rules", tags=["firewall"])
def rules() -> list[dict]:
    return ngfw().fw.list()


def _rule(r: RuleIn, by: str) -> Rule:
    return Rule(**r.model_dump(), source=f"manual:{by}")


@app.post("/api/v1/rules", tags=["firewall"])
def add_rule(r: RuleIn, principal=Depends(require("admin"))) -> dict:
    n = ngfw()
    rule = n.add_rule(_rule(r, principal.subject), principal.subject)
    return {**rule.to_dict(), "enforcement": n.fw.enforcement(rule.rule_id)}


@app.put("/api/v1/rules/{rule_id}", tags=["firewall"])
def edit_rule(rule_id: str, r: RuleIn, principal=Depends(require("admin"))) -> dict:
    n = ngfw()
    rule = n.edit_rule(rule_id, _rule(r, principal.subject), principal.subject)
    if rule is None:
        raise HTTPException(404, "rule not found")
    return {**rule.to_dict(), "enforcement": n.fw.enforcement(rule.rule_id)}


@app.delete("/api/v1/rules/{rule_id}", tags=["firewall"])
def delete_rule(rule_id: str, principal=Depends(require("admin"))) -> dict:
    if not ngfw().remove_rule(rule_id, principal.subject):
        raise HTTPException(404, "rule not found")
    return {"removed": rule_id}


@app.get("/api/v1/firewall/states", tags=["firewall"])
def firewall_states(limit: int = Query(100, ge=1, le=1000)) -> dict:
    """What each state means, which changes are valid, and the most recent changes."""
    n = ngfw()
    counts = Counter(FROM_ENFORCEMENT[r["enforcement"]] for r in n.fw.list())
    if n.safety:
        counts["PENDING_APPROVAL"] = len(n.safety.list_pending())
    return {"decisions": DECISIONS, "states": RULE_STATES, "counts": dict(counts),
            "transitions": {k or "new": sorted(v) for k, v in TRANSITIONS.items()},
            "history": n.lifecycle.history(limit)}


@app.get("/api/v1/firewall/changes", tags=["firewall"])
def rule_changes(limit: int = Query(100, ge=1, le=1000)) -> list[dict]:
    return ngfw().rule_changes(limit)


@app.post("/api/v1/firewall/changes/{change_id}/rollback", tags=["firewall"])
def rollback_change(change_id: str, principal=Depends(require("admin"))) -> dict:
    c = ngfw().rollback_change(change_id, principal.subject)
    if c is None:
        raise HTTPException(404, "change not found")
    return {"rolled_back": change_id}


@app.get("/api/v1/firewall/status", tags=["firewall"])
def firewall_status() -> dict:
    n = ngfw()
    out = n.fw.status()
    if n.fw.live:
        try:
            out["kernel_packets"] = n.fw.backend.counters()
        except EnforcementError as e:
            out["kernel_packets_error"] = str(e)
    return out


# ------------------------------------------------------------------ connected hosts (admin)
class BlockIn(BaseModel):
    isolate: bool = False                 # True = quarantine (cut both directions), False = drop inbound
    reason: str = ""


@app.get("/api/v1/hosts", tags=["hosts"])
def hosts() -> list[dict]:
    """Every host the firewall has seen, with trust + current enforcement status (admin console)."""
    return ngfw().host_inventory()


@app.post("/api/v1/hosts/{ip}/trust", tags=["hosts"])
def host_trust(ip: str, principal=Depends(require("admin"))) -> dict:
    """Mark a host SAFE: allowlist it (never blocked) and clear any block/isolate rules."""
    return ngfw().trust_host(ip, by=principal.subject)


@app.post("/api/v1/hosts/{ip}/untrust", tags=["hosts"])
def host_untrust(ip: str, principal=Depends(require("admin"))) -> dict:
    return ngfw().untrust_host(ip, by=principal.subject)


@app.post("/api/v1/hosts/{ip}/block", tags=["hosts"])
def host_block(ip: str, body: BlockIn | None = None, principal=Depends(require("admin"))) -> dict:
    """Mark a host HARMFUL: install a persistent block (or isolate/quarantine) rule."""
    body = body or BlockIn()
    return ngfw().block_host(ip, by=principal.subject, isolate=body.isolate, reason=body.reason)


@app.post("/api/v1/hosts/{ip}/unblock", tags=["hosts"])
def host_unblock(ip: str, principal=Depends(require("admin"))) -> dict:
    return ngfw().unblock_host(ip, by=principal.subject)


@app.delete("/api/v1/hosts/{ip}", tags=["hosts"])
def host_forget(ip: str, principal=Depends(require("admin"))) -> dict:
    """Forget a host: remove it from the inventory and drop its rules + trust entry."""
    return ngfw().forget_host(ip, by=principal.subject)


# ------------------------------------------------------------------ zero trust
@app.post("/api/v1/access/evaluate", tags=["zero-trust"])
def access(req: AccessIn, principal=Depends(require("analyst"))) -> dict:
    n = ngfw()
    d = n.pdp.evaluate(AccessRequest(**req.model_dump())).to_dict()
    ev = {"type": "zt_access", "severity": "medium" if d["decision"] == "DENY" else "info",
          "requested_by": principal.subject, **d}
    n.audit.append(ev)
    n._event(ev)
    return d


@app.post("/api/v1/access/jit", tags=["zero-trust"])
def jit(req: JITIn, principal=Depends(require("analyst"))) -> dict:
    n = ngfw()
    g = vars(n.pdp.request_jit(req.user, req.role, req.resource, req.actions, req.justification, req.minutes,
                               requested_by=principal.subject))
    n.record_admin(principal.subject, "JIT_REQUEST",
                   f"{principal.subject} requested {req.resource} for {req.user}: {g['status']}",
                   grant_id=g["grant_id"])
    return g


@app.post("/api/v1/access/jit/{grant_id}/approve", tags=["zero-trust"])
def jit_approve(grant_id: str, principal=Depends(require("analyst"))) -> dict:
    n = ngfw()
    g = vars(n.pdp.approve_jit(grant_id, principal.subject))
    n.record_admin(principal.subject, "JIT_APPROVE", f"{principal.subject} approved {grant_id}", "medium",
                   grant_id=grant_id)
    return g


@app.post("/api/v1/access/jit/{grant_id}/revoke", tags=["zero-trust"])
def jit_revoke(grant_id: str, principal=Depends(require("analyst"))) -> dict:
    n = ngfw()
    g = vars(n.pdp.revoke_jit(grant_id))
    n.record_admin(principal.subject, "JIT_REVOKE", f"{principal.subject} revoked {grant_id}", "medium",
                   grant_id=grant_id)
    return g


@app.delete("/api/v1/access/sessions/{session_id}", tags=["zero-trust"])
def session_revoke(session_id: str, principal=Depends(require("analyst"))) -> dict:
    n = ngfw()
    if not n.pdp.end_session(session_id):
        raise HTTPException(404, "session not found")
    n.record_admin(principal.subject, "SESSION_REVOKE", f"{principal.subject} ended access session {session_id}")
    return {"revoked": session_id}


class IdentityIn(BaseModel):
    user: str = Field(min_length=1, max_length=MAX_STR)
    role: str = Field(max_length=64)
    enabled: bool = True


@app.get("/api/v1/access/identities", tags=["zero-trust"])
def identities() -> list[dict]:
    n = ngfw()
    n.pdp.load()
    return sorted(n.pdp.identities.values(), key=lambda i: i["user"])


@app.put("/api/v1/access/identities", tags=["zero-trust"])
def set_identity_record(i: IdentityIn, principal=Depends(require("admin"))) -> dict:
    n = ngfw()
    rec = n.pdp.set_identity(i.user, i.role, i.enabled)
    n.record_admin(principal.subject, "IDENTITY_SET",
                   f"{principal.subject} set {i.user} to {i.role} ({'enabled' if i.enabled else 'disabled'})", "medium")
    return rec


@app.delete("/api/v1/access/identities/{user}", tags=["zero-trust"])
def delete_identity_record(user: str, principal=Depends(require("admin"))) -> dict:
    n = ngfw()
    if not n.pdp.remove_identity(user):
        raise HTTPException(404, "identity not found")
    n.record_admin(principal.subject, "IDENTITY_REMOVE", f"{principal.subject} removed {user}", "medium")
    return {"removed": user}


@app.get("/api/v1/access/grants", tags=["zero-trust"])
def grants() -> list[dict]:
    n = ngfw()
    n.pdp.load()
    return [vars(g) for g in sorted(n.pdp.grants.values(), key=lambda g: -g.expires_at)][:100]


@app.get("/api/v1/access/decisions", tags=["zero-trust"])
def decisions(limit: int = Query(50, ge=1, le=1000)) -> list[dict]:
    return [d.to_dict() for d in ngfw().pdp.decisions[-limit:]][::-1]


@app.get("/api/v1/access/sessions", tags=["zero-trust"])
def sessions() -> list[dict]:
    return [{"session_id": k, **v} for k, v in ngfw().pdp.sessions.items()]


@app.get("/api/v1/risk", tags=["zero-trust"])
def risk(n: int = Query(15, ge=1, le=500)) -> list[dict]:
    u = ngfw().ueba
    out = u.top(n)
    for r in out:
        r["history"] = [(round(t), v) for t, v in u.profiles[r["entity"]].history[-60:]]
    return out


@app.get("/api/v1/policy", tags=["zero-trust"])
def policy() -> dict:
    return ngfw().pdp.policy


# ------------------------------------------------------------------ SOAR
@app.get("/api/v1/soar/playbooks", tags=["soar"])
def playbooks() -> list[dict]:
    return [{"id": p.pb_id, "name": p.name, "triggers": p.triggers, "min_confidence": p.min_confidence,
             "severity": p.severity, "steps": [s.action for s in p.steps], "description": p.description}
            for p in PLAYBOOKS]


@app.get("/api/v1/soar/runs", tags=["soar"])
def runs(limit: int = Query(50, ge=1, le=500)) -> list[dict]:
    ngfw().soar.close_expired()
    return [r.to_dict() for r in list(ngfw().soar.runs)[:limit]]


@app.get("/api/v1/soar/tickets", tags=["soar"])
def tickets(limit: int = Query(50, ge=1, le=500)) -> list[dict]:
    return list(ngfw().soar.tickets)[:limit]


# ------------------------------------------------------------------ audit
@app.get("/api/v1/audit/verify", tags=["audit"])
def audit_verify() -> dict:
    return AuditLog.verify(ngfw().audit.path)


@app.get("/api/v1/audit", tags=["audit"])
def audit_search(q: str = Query("", max_length=200), kind: str = Query("", max_length=40),
                 limit: int = Query(200, ge=1, le=1000), principal=Depends(require("analyst"))) -> list[dict]:
    return ngfw().audit.search(q, kind, limit)


def _csv_safe(v) -> str:
    """Stop a spreadsheet from treating attacker-controlled text as a formula."""
    v = "" if v is None else str(v)
    return "'" + v if v.lstrip()[:1] in ("=", "+", "-", "@") or v[:1] in ("\t", "\r") else v


@app.get("/api/v1/audit/export", tags=["audit"])
def audit_export(format: str = Query("jsonl", pattern="^(jsonl|csv)$"), q: str = Query("", max_length=200),
                 kind: str = Query("", max_length=40), principal=Depends(require("admin"))) -> Response:
    n = ngfw()
    rows = n.audit.search(q, kind, 10000)
    n.record_admin(principal.subject, "AUDIT_EXPORT", f"{principal.subject} exported {len(rows)} audit records")
    if format == "jsonl":
        body, media = "".join(json.dumps(r) + "\n" for r in rows), "application/x-ndjson"
    else:
        cols = ["ts", "type", "action", "label", "severity", "src_ip", "dst_ip", "dst_port", "user", "by",
                "enforcement", "rationale", "hash"]
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(cols)
        w.writerows([_csv_safe(r.get(c)) for c in cols] for r in rows)
        body, media = buf.getvalue(), "text/csv"
    return Response(body, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="cognisecure-audit.{format}"'})


@app.get("/api/v1/audit/{flow_id}", tags=["audit"])
def audit_get(flow_id: str, principal=Depends(require("analyst"))) -> dict:
    rec = ngfw().audit.find("flow_id", flow_id)
    if not rec:
        raise HTTPException(404, "no audit record")
    return rec


# ------------------------------------------------------------------ simulator
@app.post("/api/v1/simulator/{cmd}", tags=["simulator"])
def simulator(cmd: str, campaign: str | None = None, principal=Depends(require("analyst"))) -> dict:
    ngfw()
    sim: Simulator = state["sim"]
    if cmd in ("start", "attack") and not simulator_allowed():
        raise HTTPException(409, "the simulator is disabled in production, while enforcing real rules, and with "
                                 "the flow model. For a demo, use NGFW_DETECTOR=ensemble")
    ngfw().record_admin(principal.subject, f"SIMULATOR_{cmd.upper()[:16]}", f"{principal.subject}: simulator {cmd[:16]}")
    if cmd == "start":
        sim.start()
    elif cmd == "stop":
        sim.stop()
    elif cmd == "attack":
        return {"launched": sim.trigger(campaign)}
    else:
        raise HTTPException(400, "cmd must be start|stop|attack")
    return {"running": sim.running}


@app.get("/api/v1/simulator/campaigns", tags=["simulator"])
def campaigns() -> list[str]:
    return [c[0] for c in CAMPAIGNS]


@app.get("/healthz", include_in_schema=False)
def health() -> dict:
    """Liveness: the process is responding. Says nothing about protection; see /readyz."""
    return {"ok": True}


def readiness() -> dict[str, bool]:
    n = state.get("ngfw")
    last = n.last_housekeeping if n else None
    return {
        "model_loaded": n is not None,
        "enforcement_healthy": bool(n and n.fw.status()["healthy"]),
        "housekeeping_running": bool(last and time.time() - last < 30 and not state.get("housekeeping_error")),
        "audit_writable": bool(n and n.audit.status()["healthy"]),
        **(state["maintenance"].checks() if "maintenance" in state else {}),
    }


@app.get("/readyz", include_in_schema=False)
def ready() -> JSONResponse:
    checks = readiness()
    return JSONResponse({"ready": all(checks.values()), **checks}, status_code=200 if all(checks.values()) else 503)


# ------------------------------------------------------------------ auth
class TokenIn(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)
    code: str | None = Field(None, max_length=32, description="authenticator or recovery code")


def _identity() -> Identity:
    if "identity" not in state:
        try:
            ngfw()
        except HTTPException:       # no model yet, but accounts are available
            pass
    return state["identity"]


def _note(by: str, action: str, detail: str, severity: str = "info") -> None:
    if "ngfw" in state:
        state["ngfw"].record_admin(by, action, detail, severity)
    else:
        log.warning("%s (the audit log is unavailable until a model is loaded)", detail)


@app.post("/api/v1/auth/token", tags=["auth"])
def token(t: TokenIn, request: Request, response: Response) -> dict:
    ident = _identity()
    who = request.client.host if request.client else "unknown"
    status, role, how = ident.sign_in(t.username, t.password, t.code)
    if status == "mfa_needed":      # only ever sent after the right password
        raise HTTPException(401, "enter the code from your authenticator app", headers={"X-MFA-Required": "1"})
    if status != "ok":  # the same answer for a wrong password or code, unknown user or locked account
        _note(t.username, "LOGIN_FAILED", f"failed sign-in for {t.username!r} from {who}", "medium")
        raise HTTPException(401, "invalid credentials, or the account is temporarily locked")
    if how == "recovery":
        left = len(ident.mfa.record(t.username)["recovery"])
        _note(t.username, "MFA_RECOVERY_USED", f"{t.username} used a recovery code; {left} left", "high")
    tok = ident.start_session(t.username, role)
    secure = os.getenv("NGFW_COOKIE_SECURE", "1" if is_prod() else "0") == "1"
    response.set_cookie(COOKIE, tok, max_age=ident.session_ttl, httponly=True, samesite="strict", secure=secure,
                        path="/")
    _note(t.username, "LOGIN", f"{t.username} signed in from {who}")
    return {"access_token": tok, "token_type": "bearer", "role": role}


@app.get("/api/v1/auth/me", tags=["auth"])
def me(principal=Depends(current_principal)) -> dict:
    return {"username": principal.subject, "role": principal.role, "kind": principal.kind,
            "must_set_up_mfa": principal.must_set_up_mfa, "auth_enabled": auth_enabled(), "version": __version__,
            "environment": os.getenv("NGFW_ENV", "dev"), "simulator_allowed": simulator_allowed()}


@app.post("/api/v1/auth/logout", tags=["auth"])
def logout(response: Response, principal=Depends(current_principal)) -> dict:
    if principal.session:
        _identity().end_session(principal.session)
    response.delete_cookie(COOKIE, path="/")
    _note(principal.subject, "LOGOUT", f"{principal.subject} signed out")
    return {"signed_out": True}


class CodeIn(BaseModel):
    code: str = Field(max_length=32)


class PasswordOnlyIn(BaseModel):
    password: str = Field(max_length=256)


class PasswordAndCodeIn(PasswordOnlyIn):
    code: str = Field(max_length=32)


def _local_user(p) -> Identity:
    if p.kind != "user" or not p.session:
        raise HTTPException(400, "only signed-in local users have two-step sign-in here")
    return _identity()


@app.get("/api/v1/auth/mfa", tags=["auth"])
def mfa_status(principal=Depends(current_principal)) -> dict:
    rec = _local_user(principal).mfa.record(principal.subject)
    return {"enabled": rec is not None, "available": mfa.available(), "required": mfa.required_for(principal.role),
            "recovery_codes_left": len(rec["recovery"]) if rec else None}


@app.post("/api/v1/auth/mfa/setup", tags=["auth"])
def mfa_setup(b: PasswordOnlyIn, principal=Depends(current_principal)) -> dict:
    """Start setting it up. The password is needed, so a stolen session cannot add its own app."""
    ident = _local_user(principal)
    if ident.mfa.enabled(principal.subject):
        raise HTTPException(409, "two-step sign-in is already on")
    if ident.verify_user(principal.subject, b.password) is None:
        raise HTTPException(403, "the password is incorrect")
    return ident.mfa.begin(principal.subject)


@app.post("/api/v1/auth/mfa/enable", tags=["auth"])
def mfa_enable(b: CodeIn, principal=Depends(current_principal)) -> dict:
    ident = _local_user(principal)
    codes = ident.mfa.confirm(principal.subject, b.code.strip().replace(" ", ""))
    if codes is None:
        raise HTTPException(403, "that code is not right. Check your phone's clock, and try the next code")
    ident.revoke_sessions(principal.subject, keep=principal.session)    # they signed in with only a password
    _note(principal.subject, "MFA_ENABLE", f"{principal.subject} turned on two-step sign-in", "medium")
    return {"enabled": True, "recovery_codes": codes}


def _both_steps(principal, b: PasswordAndCodeIn) -> Identity:
    ident = _local_user(principal)
    if not ident.mfa.enabled(principal.subject):
        raise HTTPException(409, "two-step sign-in is off")
    if ident.verify_user(principal.subject, b.password, b.code) is None:
        raise HTTPException(403, "the password or code is incorrect")
    return ident


@app.post("/api/v1/auth/mfa/recovery-codes", tags=["auth"])
def mfa_recovery(b: PasswordAndCodeIn, principal=Depends(current_principal)) -> dict:
    codes = _both_steps(principal, b).mfa.replace_recovery_codes(principal.subject)
    _note(principal.subject, "MFA_RECOVERY_CODES", f"{principal.subject} replaced their recovery codes", "medium")
    return {"recovery_codes": codes}


@app.post("/api/v1/auth/mfa/disable", tags=["auth"])
def mfa_disable(b: PasswordAndCodeIn, principal=Depends(current_principal)) -> dict:
    if mfa.required_for(principal.role):
        raise HTTPException(409, "your role must use two-step sign-in. To change phones, ask an administrator to reset it")
    ident = _both_steps(principal, b)
    ident.mfa.remove(principal.subject)
    ident.revoke_sessions(principal.subject, keep=principal.session)
    _note(principal.subject, "MFA_DISABLE", f"{principal.subject} turned off two-step sign-in", "high")
    return {"enabled": False}


class PasswordIn(BaseModel):
    current: str = Field(max_length=256)
    new: str = Field(max_length=256)
    code: str | None = Field(None, max_length=32, description="needed if two-step sign-in is on")


@app.post("/api/v1/auth/password", tags=["auth"])
def change_password(p: PasswordIn, principal=Depends(current_principal)) -> dict:
    if principal.kind != "user" or not principal.session:
        raise HTTPException(400, "only signed-in local users have a password here")
    check_password_policy(principal.subject, p.new)
    if not _identity().verify_user(principal.subject, p.current, p.code):
        raise HTTPException(403, "the current password or two-step code is incorrect")
    _identity().set_password(principal.subject, p.new)
    _note(principal.subject, "PASSWORD_CHANGE", f"{principal.subject} changed their password", "medium")
    return {"changed": True, "note": "all sessions were signed out"}


class UserIn(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)
    role: str = Field("viewer", max_length=32)


class UserPatch(BaseModel):
    role: str | None = Field(None, max_length=32)
    disabled: bool | None = None
    password: str | None = Field(None, max_length=256)
    unlock: bool = False
    reset_mfa: bool = False


@app.get("/api/v1/auth/users", tags=["auth"])
def list_users(principal=Depends(require("admin"))) -> list[dict]:
    return _identity().users()


@app.post("/api/v1/auth/users", tags=["auth"])
def add_user(u: UserIn, principal=Depends(require("admin"))) -> dict:
    _identity().create_user(u.username, u.password, u.role)
    _note(principal.subject, "USER_CREATE", f"{principal.subject} created {u.username} ({u.role})", "medium")
    return {"created": u.username, "role": u.role}


@app.put("/api/v1/auth/users/{username}", tags=["auth"])
def update_user(username: str, u: UserPatch, principal=Depends(require("admin"))) -> dict:
    ident = _identity()
    if u.reset_mfa and username == principal.subject:
        raise HTTPException(409, "another administrator must reset your two-step sign-in, or use the command line")
    if u.password is not None:
        check_password_policy(username, u.password)     # check everything before changing anything
    out = ident.update_user(username, u.role, u.disabled)
    if u.password is not None:
        ident.set_password(username, u.password)
    if u.unlock:
        ident.unlock(username)
    if u.reset_mfa:         # update_user has already ended their sessions
        ident.mfa.remove(username)
    changed = [k for k, v in u.model_dump().items() if v not in (None, False) or k == "disabled" and v is False]
    _note(principal.subject, "USER_UPDATE", f"{principal.subject} changed {', '.join(changed)} of {username}", "medium")
    return out


@app.delete("/api/v1/auth/users/{username}", tags=["auth"])
def delete_user(username: str, principal=Depends(require("admin"))) -> dict:
    if username == principal.subject:
        raise HTTPException(409, "you cannot delete your own account")
    _identity().delete_user(username)
    _note(principal.subject, "USER_DELETE", f"{principal.subject} deleted {username}", "high")
    return {"deleted": username}


class KeyIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    role: str = Field("collector", max_length=32)
    expires_days: int | None = Field(None, ge=1, le=3650, description="stops working after this many days")


@app.get("/api/v1/auth/apikeys", tags=["auth"])
def list_keys(principal=Depends(require("admin"))) -> list[dict]:
    return _identity().api_keys()


@app.post("/api/v1/auth/apikeys", tags=["auth"])
def api_key(k: KeyIn, principal=Depends(require("admin"))) -> dict:
    raw = _identity().issue_api_key(k.name, k.role, k.expires_days)
    _note(principal.subject, "APIKEY_CREATE", f"{principal.subject} created key {k.name!r} ({k.role}), "
          + (f"expiring in {k.expires_days} day(s)" if k.expires_days else "which does not expire"), "medium")
    return {"api_key": raw, "role": k.role, "note": "store this securely; it is shown only once"}


@app.delete("/api/v1/auth/apikeys/{key_id}", tags=["auth"])
def delete_key(key_id: str, principal=Depends(require("admin"))) -> dict:
    if not _identity().revoke_api_key(key_id):
        raise HTTPException(404, "key not found")
    _note(principal.subject, "APIKEY_REVOKE", f"{principal.subject} revoked key {key_id}", "medium")
    return {"revoked": key_id}


# ------------------------------------------------------------------ approvals (safe automation)
@app.get("/api/v1/approvals", tags=["safety"])
def approvals(decided: bool = False, limit: int = Query(50, ge=1, le=500),
              principal=Depends(require("analyst"))) -> list[dict]:
    """Pending requests, or with ``decided`` every request of the last day, newest first."""
    s = ngfw().safety
    if not s:
        return []
    if not decided:
        return s.list_pending()
    return sorted(s.all_approvals(), key=lambda p: p.get("proposed_at", 0), reverse=True)[:limit]


@app.post("/api/v1/approvals/{action_id}/approve", tags=["safety"])
def approve(action_id: str, principal=Depends(require("analyst"))) -> dict:
    n = ngfw()
    pa = n.safety.approve(action_id, principal.subject)
    if not pa:
        raise HTTPException(409, "not pending: it does not exist or has already been decided")
    n.soar.execute_approved(pa)
    n.record_admin(principal.subject, "APPROVAL_APPROVE",
                   f"{principal.subject} approved {pa.action}: {pa.status} ({pa.result})",
                   "high" if pa.status == "failed" else "medium", approval_id=pa.id)
    return pa.to_dict()


@app.post("/api/v1/approvals/{action_id}/reject", tags=["safety"])
def reject(action_id: str, principal=Depends(require("analyst"))) -> dict:
    pa = ngfw().safety.reject(action_id, principal.subject)
    if not pa:
        raise HTTPException(409, "not pending: it does not exist or has already been decided")
    ngfw().soar.resolve(pa.id, "rejected", f"refused by {pa.approver}")
    ngfw().record_admin(principal.subject, "APPROVAL_REJECT", f"{principal.subject} rejected {pa.action}",
                        "medium", approval_id=pa.id)
    return pa.to_dict()


@app.post("/api/v1/safety/mode", tags=["safety"])
def set_mode(mode: str, principal=Depends(require("admin"))) -> dict:
    if mode not in SafetyController.MODES:
        raise HTTPException(400, f"mode must be one of {SafetyController.MODES}")
    n = ngfw()
    old, n.safety.mode = n.safety.mode, mode
    state["store"].hset("settings", "safety", {"mode": mode})
    n.record_admin(principal.subject, "SAFETY_MODE", f"{principal.subject} changed automation from {old} to {mode}",
                   "high")
    return {"mode": mode}


@app.post("/api/v1/soar/rollback/{incident}", tags=["safety"])
def rollback(incident: str, principal=Depends(require("analyst"))) -> dict:
    n = ngfw()
    out = n.safety.rollback(incident, n.fw)
    pa = n.safety.lookup(incident)
    if pa is not None and out["status"] != "not_found":     # an approved response: show that it was undone
        pa.undone_at, pa.undo_status = time.time(), out["status"]
        n.safety.save(pa)
    n.record_admin(principal.subject, "SOAR_ROLLBACK",
                   f"{principal.subject} rolled back {incident}: {out['status'].replace('_', ' ')}, "
                   f"{out['rules_removed']} rule(s) removed, {len(out['failed'])} failed",
                   "high" if out["failed"] else "medium", failed=out["failed"], not_undone=out["not_undone"])
    return out


# ------------------------------------------------------------------ threat intel
@app.get("/api/v1/intel", tags=["intel"])
def intel_status() -> dict:
    n = ngfw()
    return n.intel.meta if n.intel else {"enabled": False}


@app.post("/api/v1/intel/refresh", tags=["intel"])
def intel_refresh(principal=Depends(require("admin"))) -> dict:
    n = ngfw()
    n.record_admin(principal.subject, "INTEL_REFRESH", f"{principal.subject} refreshed threat intelligence")
    return n.intel.refresh() if n.intel else {"enabled": False}


# ------------------------------------------------------------------ device posture (MDM/EDR webhook)
class PostureIn(BaseModel):
    device: str = Field(min_length=1, max_length=MAX_STR)
    compliant: bool
    issue: str | None = Field(None, max_length=500)


@app.post("/api/v1/posture", tags=["zero-trust"])
def posture(records: list[PostureIn], principal=Depends(require("analyst"))) -> dict:
    n = ngfw()
    ended = []
    for r in records[:1000]:
        ended += n.pdp.set_posture(r.device, r.compliant, r.issue, source=principal.subject)
        n.record_admin(principal.subject, "POSTURE_SET",
                       f"{r.device} is {'compliant' if r.compliant else 'non-compliant'}")
    return {"updated": len(records[:1000]), "sessions_ended": ended}


@app.get("/api/v1/posture", tags=["zero-trust"])
def posture_list() -> list[dict]:
    n = ngfw()
    n.pdp.load()
    return [{**v, "device": d} for d, v in n.ueba.device_posture.items()][:1000]


# ------------------------------------------------------------------ prometheus metrics
@app.get("/metrics", include_in_schema=False)
def metrics():
    from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
    from starlette.responses import Response as SResponse
    from ..mlops import metrics as m
    n = state.get("ngfw")
    m.READY.set(all(readiness().values()))
    if n:
        from ..mlops.metrics import ACTIVE_RULES, ACTIVE_SESSIONS, RISK
        fw = n.fw.status()
        m.ENFORCEMENT_LIVE.set(fw["live"])
        m.ENFORCEMENT_EXPECTED.set(fw["configured_live"])
        m.ENFORCEMENT_HEALTHY.set(fw["healthy"])
        m.RULES_NOT_ENFORCED.set(max(0, fw["rules_desired"] - fw["rules_enforced"]) if fw["live"] else 0)
        m.DRIFT_REPAIRS.set(fw["drift_repairs"])
        m.MODEL_ERRORS.set(n.stats["model_errors"])
        m.PENDING.set(len(n.safety.list_pending()) if n.safety else 0)
        sensors = n.sensor_status()
        m.STALE_SENSORS.set(sum(x["stale"] for x in sensors))
        m.UNINSPECTED.set(sum(x["stats"].get("uninspected_overload", 0) for x in sensors))
        m.INCOMPLETE.set(sum(r.status in ("failed", "partial", "interrupted") and time.time() - r.started < 3600
                             for r in list(n.soar.runs)))
        m.AUDIT_HEALTHY.set(n.audit.status()["healthy"])
        drift = n.drift_report()
        if drift["ready"]:
            m.DRIFTED.set(len(drift["drifted_features"]))
            for feature, value in drift["psi"].items():
                m.DRIFT.labels(feature=feature).set(value)
        recent = [e for e in list(n.events) if e.get("probs")]
        if len(recent) >= 100:
            m.BENIGN_RATE.set(sum(e["label"] == "BENIGN" for e in recent) / len(recent))
        ACTIVE_RULES.set(len(n.fw.rules))
        ACTIVE_SESSIONS.set(len(n.pdp.sessions))
        top = n.ueba.top(1)
        RISK.set(top[0]["risk"] if top else 0)
    return SResponse(generate_latest(), media_type=CONTENT_TYPE_LATEST)


# ------------------------------------------------------------------ websocket
@app.websocket("/ws/events")
async def ws_events(ws: WebSocket) -> None:
    await ws.accept()
    last = ticks = 0
    try:
        n = await run_in_threadpool(ngfw)
        # backlog on connect: all recent threats / Zero Trust events plus the latest 100 flows
        backlog = list(n.events)
        recent = {e["seq"] for e in backlog[-100:]}
        first = [e for e in backlog if e["seq"] in recent or e.get("type") != "flow" or e.get("label") != "BENIGN"]
        if first:
            await ws.send_json(first[-600:])
            last = backlog[-1]["seq"]
        while True:
            evs = [e for e in list(n.events) if e["seq"] > last]
            if evs:
                last = evs[-1]["seq"]
                await ws.send_json(evs[-300:])
            await asyncio.sleep(0.5)
            ticks += 1
            # signing out or disabling the account must also close streams that are already open
            if ticks % 6 == 0 and await run_in_threadpool(authenticate, ws, False) is None:
                await ws.close(code=4401)
                return
    except (WebSocketDisconnect, RuntimeError):
        return


# ------------------------------------------------------------------ operations and console
app.include_router(make_router(ngfw, state, MODEL_DIR, POLICY, readiness))

if os.path.isdir(DASHBOARD):
    app.mount("/assets", StaticFiles(directory=os.path.join(DASHBOARD, "assets")), name="assets")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(os.path.join(DASHBOARD, "index.html"), headers={"Cache-Control": "no-cache"})

    # Addresses of the earlier standalone pages, which are now part of the console.
    @app.get("/attack", include_in_schema=False)
    def attack_redirect():
        return RedirectResponse("/#/threats")

    @app.get("/admin", include_in_schema=False)
    def admin_redirect():
        return RedirectResponse("/#/devices")
else:
    @app.get("/", include_in_schema=False)
    def index():
        return JSONResponse({"message": "Console not built. Run: make ui"})
