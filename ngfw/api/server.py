"""REST + WebSocket API (FastAPI) and static hosting of the SOC dashboard.

  uvicorn ngfw.api.server:app --host 0.0.0.0 --port 8000
  open http://localhost:8000   (interactive API docs at /docs)
"""
from __future__ import annotations

import asyncio
import logging
import os
import time

import numpy as np
import pandas as pd
from fastapi import Depends, FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from ..audit import AuditLog
from ..data.schema import SEQ_CHANNELS, SEQ_LEN, TABULAR_FEATURES
from ..firewall.enforcer import Rule
from ..firewall.pipeline import NGFW
from ..integrations import ext_authz
from ..integrations.threatintel import ThreatIntel
from ..models.engine import DetectionEngine
from ..security.auth import (Identity, auth_enabled, current_principal, make_token, require,
                             set_identity, validate_startup)
from ..security.ratelimit import RateLimitMiddleware
from .loadshed import LoadShedMiddleware
from ..simulator import CAMPAIGNS, Simulator
from ..soar.playbooks import PLAYBOOKS
from ..soar.safety import Guardrails, SafetyController
from ..state.store import make_store
from ..zerotrust.pdp import AccessRequest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MODEL_DIR = os.getenv("NGFW_MODEL_DIR", os.path.join(ROOT, "artifacts", "model"))
POLICY = os.getenv("NGFW_POLICY", os.path.join(ROOT, "config", "policy.yaml"))
AUDIT = os.getenv("NGFW_AUDIT", os.path.join(ROOT, "artifacts", "audit.jsonl"))
DASHBOARD = os.path.join(ROOT, "dashboard", "dist")

from ..mlops.metrics import configure_logging  # noqa: E402
configure_logging(json_logs=os.getenv("JSON_LOGS", "0") == "1", level=os.getenv("LOG_LEVEL", "INFO"))
log = logging.getLogger("ngfw.api")

app = FastAPI(title="CogniSecure AI-NGFW API", version="1.1.0",
              description="AI-driven Next-Generation Firewall with Zero Trust enforcement")
# CORS is locked to configured origins; "*" only if explicitly opted in (dev).
_origins = os.getenv("CORS_ORIGINS", "").split(",") if os.getenv("CORS_ORIGINS") else []
app.add_middleware(CORSMiddleware, allow_origins=_origins or ([] if os.getenv("NGFW_ENV") == "prod" else ["*"]),
                   allow_methods=["*"], allow_headers=["*"], allow_credentials=bool(_origins))

state: dict = {}


def ngfw() -> NGFW:
    if "ngfw" not in state:
        if not os.path.exists(os.path.join(MODEL_DIR, "ensemble.joblib")):
            raise HTTPException(503, f"No trained model in {MODEL_DIR}. Run: python -m scripts.train")
        eng = DetectionEngine.load(MODEL_DIR)
        store = make_store(os.getenv("NGFW_STATE", "memory"))
        safety = SafetyController(mode=os.getenv("NGFW_MODE", "assisted"), guardrails=Guardrails(), store=store)
        intel = ThreatIntel(store=store)
        if os.getenv("INTEL_STATIC") or os.getenv("TAXII_URL") or os.getenv("MISP_URL"):
            intel.start()
        n = NGFW(eng, POLICY, AUDIT, rl_path=os.path.join(MODEL_DIR, "rl_policy.pt"),
                 backend=os.getenv("NGFW_BACKEND", "dryrun"),
                 segmentation_mode=os.getenv("NGFW_SEGMENTATION", "monitor"),
                 store=store, safety=safety, metrics=True, intel=intel)
        state["ngfw"] = n
        state["store"] = store
        state["identity"] = Identity(store=store)
        set_identity(state["identity"])
        state["sim"] = Simulator(n, rate=float(os.getenv("SIM_RATE", "25")))
        if os.getenv("SIM_AUTOSTART", "1") == "1":
            state["sim"].start()
    return state["ngfw"]


app.add_middleware(LoadShedMiddleware)
app.add_middleware(RateLimitMiddleware)
ext_authz.install(app, ngfw)


@app.on_event("startup")
def _startup() -> None:
    # Refuse to boot a production deployment that is misconfigured for security.
    problems = validate_startup()
    if problems:
        for p in problems:
            log.error("startup refused: %s", p)
        raise RuntimeError("insecure production configuration: " + "; ".join(problems))
    if not auth_enabled():
        log.warning("AUTH IS DISABLED (AUTH_DISABLED=1) — anyone who can reach this API has admin. "
                    "This is for local demos only; never expose it. Set NGFW_ENV=prod to enforce auth.")
    try:
        ngfw()
    except HTTPException as e:
        log.warning(e.detail)


# ------------------------------------------------------------------ schemas
# Input hardening: bounds so a malformed/oversized payload cannot exhaust firewall memory.
MAX_FLOWS_PER_REQUEST = 1000
MAX_SEQ_LEN = 4096          # packet_sizes / packet_iats_ms are truncated to SEQ_LEN anyway
MAX_FEATURES = 256
MAX_STR = 256               # ip/user/device/flow_id length cap


class FlowIn(BaseModel):
    flow_id: str | None = Field(None, max_length=MAX_STR)
    src_ip: str = Field(max_length=MAX_STR)
    dst_ip: str = Field(max_length=MAX_STR)
    dst_port: int = Field(ge=0, le=65535)
    user: str = Field("-", max_length=MAX_STR)
    device: str | None = Field(None, max_length=MAX_STR)
    ts: float | None = None
    features: dict[str, float] = Field(default_factory=dict, description=f"any of {TABULAR_FEATURES}")
    packet_sizes: list[float] | None = Field(None, max_length=MAX_SEQ_LEN,
                                             description="signed sizes of first packets (+client, -server)")
    packet_iats_ms: list[float] | None = Field(None, max_length=MAX_SEQ_LEN)

    @field_validator("features")
    @classmethod
    def _cap_features(cls, v: dict[str, float]) -> dict[str, float]:
        if len(v) > MAX_FEATURES:
            raise ValueError(f"too many features (max {MAX_FEATURES})")
        return v


class AccessIn(BaseModel):
    user: str
    role: str
    device: str
    resource: str
    action: str = "read"
    mfa_passed: bool = False
    src_ip: str | None = None


class JITIn(BaseModel):
    user: str
    role: str
    resource: str
    actions: list[str]
    justification: str
    minutes: int = 30


class RuleIn(BaseModel):
    action: str
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    reason: str = "manual"
    ttl_seconds: int | None = 3600


# ------------------------------------------------------------------ flows
@app.post("/api/v1/flows", tags=["detection"])
def ingest(flows: list[FlowIn]) -> list[dict]:
    """Score flows (e.g. from a Zeek/CICFlowMeter exporter or the pcap extractor)."""
    if len(flows) > MAX_FLOWS_PER_REQUEST:
        raise HTTPException(status_code=413, detail=f"too many flows (max {MAX_FLOWS_PER_REQUEST} per request)")
    rows, seqs = [], np.zeros((len(flows), SEQ_LEN, SEQ_CHANNELS), np.float32)
    for i, f in enumerate(flows):
        rows.append({**f.features, "flow_id": f.flow_id or f"api-{int(time.time() * 1e6)}-{i}", "src_ip": f.src_ip,
                     "dst_ip": f.dst_ip, "dst_port": f.dst_port, "user": f.user, "device": f.device or f.src_ip,
                     "ts": f.ts or time.time()})
        if f.packet_sizes:
            k = min(SEQ_LEN, len(f.packet_sizes))
            seqs[i, :k, 0] = np.array(f.packet_sizes[:k]) / 1500.0
            if f.packet_iats_ms:
                seqs[i, :k, 1] = np.log1p(np.array(f.packet_iats_ms[:k])) / 10.0
    return ngfw().process(pd.DataFrame(rows), seqs)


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
    s["intel_blocks"] = n.stats.get("intel_blocks", 0)
    s["pending_approvals"] = len(n.safety.list_pending()) if n.safety else 0
    s["state_backend"] = os.getenv("NGFW_STATE", "memory")
    return s


@app.get("/api/v1/events", tags=["dashboard"])
def events(since: int = 0, limit: int = 200, only_threats: bool = False) -> list[dict]:
    evs = [e for e in list(ngfw().events) if e["seq"] > since]
    if only_threats:
        evs = [e for e in evs if e.get("type") != "flow" or e.get("label") not in ("BENIGN",)]
    return evs[-limit:]


@app.get("/api/v1/timeline", tags=["dashboard"])
def timeline(minutes: int = 30) -> list[dict]:
    return ngfw().timeline_series(minutes)


@app.get("/api/v1/heatmap", tags=["dashboard"])
def heatmap() -> list[dict]:
    return ngfw().heatmap()


@app.get("/api/v1/topology", tags=["dashboard"])
def topology(limit: int = 150) -> dict:
    return ngfw().topology(limit)


@app.get("/api/v1/model", tags=["detection"])
def model_info() -> dict:
    return ngfw().engine.metrics


# ------------------------------------------------------------------ firewall rules
@app.get("/api/v1/rules", tags=["firewall"])
def rules() -> list[dict]:
    return ngfw().fw.list()


@app.post("/api/v1/rules", tags=["firewall"])
def add_rule(r: RuleIn, principal=Depends(require("admin"))) -> dict:
    rule = ngfw().fw.add(Rule(**r.model_dump(), source=f"manual:{principal.subject}"))
    log.info("rule added", extra={"extra_fields": {"by": principal.subject, "rule": rule.rule_id}})
    return rule.to_dict()


@app.delete("/api/v1/rules/{rule_id}", tags=["firewall"])
def delete_rule(rule_id: str, principal=Depends(require("admin"))) -> dict:
    if not ngfw().fw.remove(rule_id):
        raise HTTPException(404, "rule not found")
    log.info("rule removed", extra={"extra_fields": {"by": principal.subject, "rule": rule_id}})
    return {"removed": rule_id}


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
def access(req: AccessIn) -> dict:
    return ngfw().pdp.evaluate(AccessRequest(**req.model_dump())).to_dict()


@app.post("/api/v1/access/jit", tags=["zero-trust"])
def jit(req: JITIn) -> dict:
    return vars(ngfw().pdp.request_jit(req.user, req.role, req.resource, req.actions, req.justification, req.minutes))


@app.post("/api/v1/access/jit/{grant_id}/approve", tags=["zero-trust"])
def jit_approve(grant_id: str, principal=Depends(require("analyst"))) -> dict:
    return vars(ngfw().pdp.approve_jit(grant_id, principal.subject))


@app.get("/api/v1/access/grants", tags=["zero-trust"])
def grants() -> list[dict]:
    return [vars(g) for g in sorted(ngfw().pdp.grants.values(), key=lambda g: -g.expires_at)][:100]


@app.get("/api/v1/access/decisions", tags=["zero-trust"])
def decisions(limit: int = 50) -> list[dict]:
    return [d.to_dict() for d in ngfw().pdp.decisions[-limit:]][::-1]


@app.get("/api/v1/access/sessions", tags=["zero-trust"])
def sessions() -> list[dict]:
    return [{"session_id": k, **v} for k, v in ngfw().pdp.sessions.items()]


@app.get("/api/v1/risk", tags=["zero-trust"])
def risk(n: int = 15) -> list[dict]:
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
def runs(limit: int = 50) -> list[dict]:
    return [r.to_dict() for r in list(ngfw().soar.runs)[:limit]]


@app.get("/api/v1/soar/tickets", tags=["soar"])
def tickets(limit: int = 50) -> list[dict]:
    return list(ngfw().soar.tickets)[:limit]


# ------------------------------------------------------------------ audit
@app.get("/api/v1/audit/verify", tags=["audit"])
def audit_verify() -> dict:
    return AuditLog.verify(AUDIT) if os.path.exists(AUDIT) else {"valid": True, "records_checked": 0}


@app.get("/api/v1/audit/{flow_id}", tags=["audit"])
def audit_get(flow_id: str) -> dict:
    rec = ngfw().audit.find("flow_id", flow_id)
    if not rec:
        raise HTTPException(404, "no audit record")
    return rec


# ------------------------------------------------------------------ simulator
@app.post("/api/v1/simulator/{cmd}", tags=["simulator"])
def simulator(cmd: str, campaign: str | None = None, principal=Depends(require("analyst"))) -> dict:
    ngfw()
    sim: Simulator = state["sim"]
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
    return {"ok": True, "model_loaded": "ngfw" in state}


# ------------------------------------------------------------------ auth
class TokenIn(BaseModel):
    username: str
    password: str


@app.post("/api/v1/auth/token", tags=["auth"])
def token(t: TokenIn) -> dict:
    ngfw()
    role = state["identity"].verify_user(t.username, t.password)
    if not role:
        raise HTTPException(401, "invalid credentials")
    return {"access_token": make_token(t.username, role), "token_type": "bearer", "role": role}


class UserIn(BaseModel):
    username: str
    password: str
    role: str = "viewer"


@app.post("/api/v1/auth/users", tags=["auth"])
def add_user(u: UserIn, principal=Depends(require("admin"))) -> dict:
    state["identity"].add_user(u.username, u.password, u.role)
    return {"created": u.username, "role": u.role}


@app.post("/api/v1/auth/apikey", tags=["auth"])
def api_key(name: str, role: str = "viewer", principal=Depends(require("admin"))) -> dict:
    return {"api_key": state["identity"].issue_api_key(name, role), "role": role, "note": "store securely; shown once"}


# ------------------------------------------------------------------ approvals (safe automation)
@app.get("/api/v1/approvals", tags=["safety"])
def approvals(principal=Depends(require("analyst"))) -> list[dict]:
    return ngfw().safety.list_pending() if ngfw().safety else []


@app.post("/api/v1/approvals/{action_id}/approve", tags=["safety"])
def approve(action_id: str, principal=Depends(require("analyst"))) -> dict:
    pa = ngfw().safety.approve(action_id, principal.subject)
    if not pa:
        raise HTTPException(404, "no such pending action")
    # execute the now-approved action via SOAR
    n = ngfw()
    ev = pa.event
    try:
        detail = getattr(n.soar, f"_a_{pa.action}")(ev, type("P", (), {"pb_id": pa.playbook})(), **pa.params)
        pa.status, pa.result = "executed", detail
    except Exception as e:
        pa.result = f"execution failed: {e}"
    return pa.to_dict()


@app.post("/api/v1/approvals/{action_id}/reject", tags=["safety"])
def reject(action_id: str, principal=Depends(require("analyst"))) -> dict:
    pa = ngfw().safety.reject(action_id, principal.subject)
    if not pa:
        raise HTTPException(404, "no such pending action")
    return pa.to_dict()


@app.post("/api/v1/safety/mode", tags=["safety"])
def set_mode(mode: str, principal=Depends(require("admin"))) -> dict:
    if mode not in SafetyController.MODES:
        raise HTTPException(400, f"mode must be one of {SafetyController.MODES}")
    ngfw().safety.mode = mode
    return {"mode": mode}


@app.post("/api/v1/soar/rollback/{incident}", tags=["safety"])
def rollback(incident: str, principal=Depends(require("analyst"))) -> dict:
    n = ngfw()
    return n.safety.rollback(incident, n.fw) if n.safety else {"error": "safety disabled"}


# ------------------------------------------------------------------ threat intel
@app.get("/api/v1/intel", tags=["intel"])
def intel_status() -> dict:
    n = ngfw()
    return n.intel.meta if n.intel else {"enabled": False}


@app.post("/api/v1/intel/refresh", tags=["intel"])
def intel_refresh(principal=Depends(require("admin"))) -> dict:
    n = ngfw()
    return n.intel.refresh() if n.intel else {"enabled": False}


# ------------------------------------------------------------------ device posture (MDM/EDR webhook)
class PostureIn(BaseModel):
    device: str
    compliant: bool
    issue: str | None = None


@app.post("/api/v1/posture", tags=["zero-trust"])
def posture(records: list[PostureIn], principal=Depends(require("analyst"))) -> dict:
    n = ngfw()
    for r in records:
        n.ueba.device_posture[r.device] = {"compliant": r.compliant, "issue": r.issue, "source": "webhook"}
    return {"updated": len(records)}


# ------------------------------------------------------------------ prometheus metrics
@app.get("/metrics", include_in_schema=False)
def metrics():
    from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
    from starlette.responses import Response as SResponse
    n = state.get("ngfw")
    if n:
        from ..mlops.metrics import ACTIVE_RULES, ACTIVE_SESSIONS, RISK
        ACTIVE_RULES.set(len(n.fw.rules))
        ACTIVE_SESSIONS.set(len(n.pdp.sessions))
        top = n.ueba.top(1)
        RISK.set(top[0]["risk"] if top else 0)
    return SResponse(generate_latest(), media_type=CONTENT_TYPE_LATEST)


# ------------------------------------------------------------------ websocket
@app.websocket("/ws/events")
async def ws_events(ws: WebSocket) -> None:
    await ws.accept()
    last = 0
    try:
        n = ngfw()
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
    except (WebSocketDisconnect, RuntimeError):
        return


# ------------------------------------------------------------------ dashboard
if os.path.isdir(DASHBOARD):
    app.mount("/assets", StaticFiles(directory=os.path.join(DASHBOARD, "assets")), name="assets")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(os.path.join(DASHBOARD, "index.html"))
else:
    @app.get("/", include_in_schema=False)
    def index():
        return JSONResponse({"message": "Dashboard not built. cd dashboard && npm install && npm run build",
                             "docs": "/docs"})

# Standalone, demo-focused attack dashboard (self-contained HTML, served same-origin).
_ATTACK_HTML = os.path.join(ROOT, "dashboard", "attack-demo.html")
if os.path.isfile(_ATTACK_HTML):
    @app.get("/attack", include_in_schema=False)
    def attack_dashboard():
        return FileResponse(_ATTACK_HTML)

# Standalone admin console: connected hosts + trust/block/isolate/forget actions.
_ADMIN_HTML = os.path.join(ROOT, "dashboard", "admin-console.html")
if os.path.isfile(_ADMIN_HTML):
    @app.get("/admin", include_in_schema=False)
    def admin_console():
        return FileResponse(_ADMIN_HTML)
