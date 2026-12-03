"""The end-to-end decision pipeline (data-flow diagram of the proposal):

  flows ─► rule fast-path (PEP) ─► micro-segmentation check ─► AI detection engine
        ─► UEBA risk update ─► DRL policy (ALLOW/MONITOR/RATE_LIMIT/BLOCK)
        ─► SOAR playbook ─► XAI rationale ─► audit trail + SIEM + dashboard
"""
from __future__ import annotations

import logging
import os
import threading
import time
from collections import Counter, defaultdict, deque

import numpy as np
import pandas as pd

from ..audit import AuditLog
from ..data.features import FEATURES as FLOW_FEATURES
from ..data.schema import ATTACK_CLASSES, SEQ_CHANNELS, SEQ_LEN
from ..integrations.siem import SiemForwarder
from ..rl.agent import CRITICALITY, DQNAgent, make_state
from ..soar.playbooks import SOAREngine
from ..soar.safety import AWAITING
from ..xai.explain import explain
from ..zerotrust.pdp import PolicyDecisionPoint
from ..zerotrust.ueba import UEBA
from .enforcer import Enforcer, Rule, RuleError, parse_network
from .hosts import HostRegistry
from .protections import ProtectionConfig, ProtectionEngine
from .states import Lifecycle

log = logging.getLogger("ngfw.pipeline")

SEVERITY = {"BENIGN": "info", "PORTSCAN": "medium", "DOS": "high", "DDOS": "high", "BRUTEFORCE": "high",
            "WEB_ATTACK": "high", "BOTNET_C2": "critical", "EXFILTRATION": "critical", "MALWARE_DELIVERY": "critical",
            "DNS_TUNNEL": "critical", "LATERAL_MOVEMENT": "critical", "ANOMALY": "high"}


class NGFW:
    def __init__(self, engine, policy_path: str, audit_path: str = "artifacts/audit.jsonl",
                 rl_path: str | None = None, backend: str = "dryrun", segmentation_mode: str = "monitor",
                 context_window: int = 128, explain_flagged: bool = True, store=None, safety=None,
                 metrics: bool = False, intel=None, strict_identity: bool = False, model_dir: str | None = None):
        self.engine = engine
        self.store = store
        self.intel = intel  # optional ThreatIntel: known-bad IP/domain fast path + risk boost
        self.ueba = UEBA()
        self.pdp = PolicyDecisionPoint(policy_path, self.ueba, store=store, strict=strict_identity)
        if store is not None:
            self.ueba.restore(store.hget("ueba", "snapshot"))
        # NGFW_EXECUTE=1 applies rendered nft rules to the kernel (needs root + NET_ADMIN on Linux);
        # left off, the nftables backend only records the commands for the audit trail (safe for CI/demos).
        self.fw = Enforcer(backend=backend, execute=os.getenv("NGFW_EXECUTE", "0") == "1",
                           mode=os.getenv("NGFW_FW_MODE", "forward"), store=store)
        # Deterministic fast-path: stops scans/floods/brute-force on behaviour alone, before the
        # AI engine, so coverage never depends on model confidence and can't be evaded per-flow.
        self.protect = ProtectionEngine(ProtectionConfig.from_env())
        # Host inventory + admin allowlist (the "connected PCs" view). Trusted hosts bypass all
        # blocking; blocking a host is a persistent Enforcer rule (see block_host / trust_host).
        self.hosts = HostRegistry(store=store)
        self.sensors: dict[str, dict] = {}
        self._observed_at: dict[tuple, float] = {}
        self.lifecycle = Lifecycle(store)
        if safety is not None:
            safety.trusted = self.hosts.is_trusted
        self.siem = SiemForwarder()
        self.safety = safety
        self.soar = SOAREngine(self.fw, self.pdp, self.siem, safety=safety, store=store)
        self.audit = AuditLog(audit_path)
        # The flow model computes its own context. The RL policy was trained only on the older
        # ensemble's simulated outputs, so it must not act on this model's scores.
        self.flow_model = getattr(engine, "kind", "") == "flow"
        self.agent = (DQNAgent.load(rl_path) if rl_path and os.path.exists(rl_path) and not self.flow_model
                      else None)
        self.segmentation_mode = segmentation_mode
        self.explain_flagged = explain_flagged
        self.metrics_on = metrics
        self.audit_benign_rate = float(os.getenv("AUDIT_BENIGN_RATE", "0.03"))
        self.ctx_df: deque = deque(maxlen=context_window)
        self.ctx_seq: deque = deque(maxlen=context_window)
        self.src_alerts: Counter = Counter()
        self.lock = threading.Lock()
        self.process_lock = threading.RLock()
        # dashboard state
        self.events: deque = deque(maxlen=2000)
        self.seq = 0
        self.stats = Counter()
        self.class_counts = Counter()
        self.timeline: dict[int, Counter] = defaultdict(Counter)  # minute -> label counts
        self.heat: dict[tuple[str, str], int] = defaultdict(int)  # (segment, label) -> count
        self.edges: dict[tuple[str, str], dict] = {}
        self.latencies: deque = deque(maxlen=2000)
        self.started = time.time()
        self._audit_seen: dict[tuple, int] = {}
        self._ueba_saved = time.time()
        self._last_health: bool | None = None
        self.drift = self._load_drift(model_dir or (os.path.dirname(rl_path) if rl_path else None))
        self.last_housekeeping: float | None = None
        if safety is not None and store is not None:
            saved = (store.hget("settings", "safety") or {}).get("mode")
            if saved in safety.MODES:
                safety.mode = saved

    # ------------------------------------------------------------------ helpers
    def _policy_action(self, det, user_risk: float, crit: float, enc: float, src: str, rate_limited: bool
                       ) -> tuple[str, dict | None]:
        probs = np.array([det.probs[c] for c in ATTACK_CLASSES], dtype=np.float32)
        if self.agent is not None:
            s = make_state(probs, det.threat_score, det.anomaly_score, user_risk, crit, enc, self.src_alerts[src],
                           rate_limited)
            q = self.agent.q_values(s)
            return max(q, key=q.get), q
        # fallback: calibrated threshold policy
        t = det.threat_score
        if det.label in ("DOS", "DDOS") and t >= self.engine.threshold:
            return "RATE_LIMIT" if det.confidence < 0.9 else "BLOCK", None
        if t >= max(self.engine.threshold, 0.8):
            return "BLOCK", None
        if t >= self.engine.threshold:
            return "MONITOR", None
        return "ALLOW", None

    def _event(self, ev: dict) -> dict:
        if ev.get("type") == "flow":
            self.hosts.observe_event(ev)          # keep the connected-hosts inventory current
        with self.lock:
            self.seq += 1
            ev["seq"] = self.seq
            self.events.append(ev)
        if self.metrics_on:
            try:
                from ..mlops.metrics import record_event
                record_event(ev)
            except Exception:
                pass
        if self.store is not None and ev.get("type") == "flow":
            self.store.publish("events", {k: ev.get(k) for k in ("seq", "type", "label", "action", "severity",
                                                                 "src_ip", "dst_ip", "ts")})
        return ev

    @staticmethod
    def _load_drift(model_dir: str | None):
        path = os.path.join(model_dir or "", "drift_baseline.json")
        if not model_dir or not os.path.isfile(path):
            return None
        from ..mlops.drift import DriftBaseline, DriftMonitor
        return DriftMonitor(DriftBaseline.load(path))

    def confidence_histogram(self) -> list[dict]:
        """Confidence of recently scored flows, in ten equal bands."""
        bins = [0] * 10
        for e in list(self.events):
            if e.get("probs") and e.get("confidence") is not None:
                bins[min(9, int(e["confidence"] * 10))] += 1
        return [{"from": i / 10, "to": (i + 1) / 10, "count": c} for i, c in enumerate(bins)]

    def drift_report(self) -> dict:
        if self.drift is None:
            return {"configured": False, "ready": False}
        with self.process_lock:
            return {"configured": True, **self.drift.evaluate()}

    def _auto_rule(self, ml: bool = False, label: str | None = None, **kw) -> dict:
        """The only way the pipeline may create a rule. Returns what really happened.

        ``enforcement`` is enforced | simulated | failed | suppressed; only the first two count
        towards the blocked and rate-limited totals.
        """
        try:
            rule = Rule(**kw)
            if self.safety is not None:
                # destination-only rules act on the destination; otherwise the source is affected
                ok, why = self.safety.gate_rule(rule.action, [rule.src_ip or rule.dst_ip], ml=ml, event={
                    "label": label, "src_ip": rule.src_ip, "dst_ip": rule.dst_ip, "reason": rule.reason,
                    "detector": rule.source})
                if not ok:
                    if why.startswith(AWAITING):
                        self.stats["awaiting_approval"] += 1
                        return {"enforcement": "awaiting_approval", "enforcement_detail": why}
                    self.stats["suppressed"] += 1
                    return {"enforcement": "suppressed", "enforcement_detail": why}
            rule = self.fw.add(rule)
        except RuleError as e:
            self.stats["suppressed"] += 1
            return {"enforcement": "suppressed", "enforcement_detail": str(e)}
        state = self.fw.enforcement(rule.rule_id)
        if rule.action == "MONITOR":
            return {"enforcement": state, "rule_id": rule.rule_id}
        out = {"enforcement": state, "rule_id": rule.rule_id}
        if state == "failed":
            self.stats["enforcement_failures"] += 1
            out["enforcement_detail"] = self.fw.kernel_error
        else:
            self.stats["rate_limited" if rule.action == "RATE_LIMIT" else "blocked"] += 1
        return out

    # ------------------------------------------------------------------ main entry
    def process(self, df: pd.DataFrame, seqs: np.ndarray | None = None) -> list[dict]:
        # Requests and the simulator run on different threads, and the model's graph context, the
        # detectors and the counters are all shared, so batches are processed one at a time.
        with self.process_lock:
            return self._process(df, seqs)

    def _process(self, df: pd.DataFrame, seqs: np.ndarray | None = None) -> list[dict]:
        if len(df) == 0:
            return []
        df = df.reset_index(drop=True)
        raw = df        # the flow model needs to know which values were never reported
        # A gap is NaN. It is not valid JSON, counts as true, and would stay in running averages.
        numeric = df.select_dtypes("number").columns
        df = df.assign(**{c: df[c].fillna(0.0) for c in numeric})
        seqs = seqs if seqs is not None else np.zeros((len(df), SEQ_LEN, SEQ_CHANNELS), np.float32)
        t0 = time.perf_counter()
        # 0) admin allowlist: trusted sources are never blocked or inspected for enforcement
        trusted = self.hosts.refresh_trusted()
        trusted_idx = {i for i in range(len(df)) if str(df.iloc[i]["src_ip"]) in trusted} if trusted else set()
        # 1) fast path: existing firewall rules
        verdict_rule: list[Rule | None] = [self.fw.check(str(r.src_ip), str(r.dst_ip), int(r.dst_port))
                                           for r in df[["src_ip", "dst_ip", "dst_port"]].itertuples()]
        # An overloaded sensor saw only part of these, so neither the rules nor the model may judge
        # them, and they must not become context for other flows.
        partial = {i for i, v in enumerate(df["partial"]) if v is True or v == 1} if "partial" in df else set()
        live = [i for i, r in enumerate(verdict_rule)
                if i not in trusted_idx and i not in partial and (r is None or r.action not in ("BLOCK", "ISOLATE"))]
        # 1b) deterministic protection fast-path (scans/floods/brute-force) — runs before the AI
        # engine on behaviour alone. A tripped flow is enforced and skips model inference entirely.
        prot: dict[int, object] = {}
        for i in live:
            row = df.iloc[i]
            v = self.protect.check(str(row["src_ip"]), str(row["dst_ip"]), int(row["dst_port"]),
                                   row, ts=float(row.get("ts", time.time())), outcome=row.get("outcome"),
                                   dns_query=row.get("dns_query"), dns_queries=row.get("dns_queries"),
                                   turns=row.get("turns"))
            if v is not None:
                prot[i] = v
        live = [i for i in live if i not in prot]
        # 2) AI detection on live flows, with recent flows as graph context for the GNN
        dets = {}
        self._model_failed = False
        X = None
        if self.flow_model:
            try:
                # every complete flow, because it is context for later ones
                whole = [i for i in range(len(raw)) if i not in partial]
                X = np.zeros((len(raw), len(FLOW_FEATURES)), np.float32)
                if whole:
                    X[whole] = self.engine.observe(raw.iloc[whole])
            except Exception as e:
                self._model_failed = True
                self.stats["model_errors"] += 1
                log.error("feature extraction failed; deterministic layer still enforcing: %s", e)
        if live and self.flow_model:
            if X is not None:
                try:
                    dets = dict(zip(live, self.engine.predict(df.iloc[live], X=X[live])))
                    if self.drift is not None:
                        cols = self.drift.baseline.features
                        self.drift.observe([dict(zip(cols, map(float, X[i]))) for i in live])
                except Exception as e:
                    dets, self._model_failed = {}, True
                    self.stats["model_errors"] += 1
                    log.error("detection engine failed; deterministic layer still enforcing: %s", e)
        elif live:
            batch_df, batch_seq = df.iloc[live], seqs[live]
            ctx_n = len(self.ctx_df)
            full_df = pd.concat([pd.DataFrame(list(self.ctx_df)), batch_df], ignore_index=True) if ctx_n else batch_df
            full_seq = np.concatenate([np.stack(list(self.ctx_seq)), batch_seq]) if ctx_n else batch_seq
            try:
                out = self.engine.predict(full_df, full_seq)[ctx_n:]
                dets = dict(zip(live, out))
                if self.drift is not None:
                    cols = self.drift.baseline.features
                    self.drift.observe(batch_df.reindex(columns=cols, fill_value=0.0).to_dict("records"))
                for i in live:
                    self.ctx_df.append(df.iloc[i].to_dict())
                    self.ctx_seq.append(seqs[i])
            except Exception as e:  # fail-safe: never drop inspection silently; degrade to MONITOR
                self._model_failed = True
                self.stats["model_errors"] += 1
                log.error("detection engine failed; deterministic layer still enforcing: %s", e)
        ai_ms = (time.perf_counter() - t0) * 1000 / len(df)
        events = []
        for i, row in df.iterrows():
            src, dst, port = str(row["src_ip"]), str(row["dst_ip"]), int(row["dst_port"])
            user = str(row.get("user", "-"))
            ts = float(row.get("ts", time.time()))
            seg_dst = self.pdp.segment_of(dst)
            base = {"flow_id": row.get("flow_id"), "ts": ts, "src_ip": src, "dst_ip": dst, "dst_port": port,
                    "user": user, "src_segment": self.pdp.segment_of(src), "dst_segment": seg_dst,
                    "bytes": float(row.get("fwd_bytes", 0) + row.get("bwd_bytes", 0)),
                    "encrypted": bool(row.get("is_encrypted", 0))}
            if "label" in row:
                base["ground_truth"] = row["label"]
            self.stats["flows"] += 1
            # 0) admin-trusted source: force ALLOW, skip protections/AI/enforcement entirely
            if i in trusted_idx:
                self.stats["allowed"] += 1
                self.stats["trusted_allows"] += 1
                ev = {**base, "type": "flow", "label": "BENIGN", "action": "ALLOW", "severity": "info",
                      "trusted": True, "rationale": "source is on the admin allowlist (trusted)"}
                self._audit_minutely(("trusted", src), ev)
                events.append(self._event(ev))
                continue
            rule = verdict_rule[i]
            # 1b) deterministic protection trip: enforce by source and skip the AI engine
            if i in prot:
                v = prot[i]
                outcome = ({"enforcement": "alert_only"} if v.action == "MONITOR" else
                           self._auto_rule(action=v.action, label=v.label, src_ip=src, reason=v.reason, source="protection",
                                           ttl_seconds=v.ttl_seconds))
                self.stats["threats"] += 1
                if outcome["enforcement"] in ("enforced", "simulated"):
                    self.stats["protection_blocks"] += 1
                if "ground_truth" in base:
                    self.stats["tp" if base["ground_truth"] != "BENIGN" else "fp"] += 1
                self.class_counts[v.label] += 1
                self.timeline[int(ts // 60)][v.label] += 1
                self.heat[(base["dst_segment"] if base["src_segment"] == "internet" else base["src_segment"],
                           v.label)] += 1
                ev = {**base, "type": "flow", "label": v.label, "action": v.action, "severity": "high",
                      "detector": v.detector, "confidence": 1.0, "threat_score": 1.0,
                      "rationale": f"deterministic protection — {v.reason}", **outcome}
                self.audit.append(ev)
                self.siem.send(ev)
                events.append(self._event(ev))
                continue
            if i not in dets:
                if rule is not None and rule.action in ("BLOCK", "ISOLATE"):  # dropped by existing rule (no AI cost)
                    self.stats["dropped_by_rule"] += 1
                    ev = {**base, "type": "flow", "label": "RULE_MATCH", "action": rule.action, "severity": "low",
                          "rule_id": rule.rule_id, "rationale": f"matched {rule.source} rule: {rule.reason}",
                          "enforcement": self.fw.enforcement(rule.rule_id)}
                    self._audit_minutely(("rule", rule.rule_id, src), ev)
                else:  # fail-safe: model unavailable — surface the flow instead of silently allowing it
                    self.stats["monitored"] += 1
                    ev = {**base, "type": "flow", "label": "UNINSPECTED", "action": "MONITOR", "severity": "medium",
                          "rationale": "the sensor was overloaded and saw only part of this flow, so it was not judged"
                          if i in partial else
                          "detection engine unavailable — deterministic layer enforced, flow logged"}
                    self._audit_minutely(("uninspected", src), ev)
                events.append(self._event(ev))
                continue
            det = dets[i]
            self.latencies.append(ai_ms)
            # 3) micro-segmentation
            seg_ok, seg_why = self.pdp.path_allowed(src, dst, port)
            # 4) UEBA
            device = str(row.get("device", src))
            if user and user != "-":
                self.ueba.observe_flow(user, ts=ts, bytes_out=float(row.get("fwd_bytes", 0)), dst=dst, device=device,
                                       threat_score=det.threat_score if det.label != "BENIGN" else 0.0,
                                       trusted_score=self.safety is None or self.safety.ml_trusted)
            ent_risk = self.ueba.risk(user) if user and user != "-" else 0.0
            if det.threat_score >= self.engine.threshold:
                self.src_alerts[src] += 1
            # 5) policy (DRL agent)
            action, q = self._policy_action(det, ent_risk, CRITICALITY.get(seg_dst, 0.2),
                                            float(row.get("is_encrypted", 0)), src,
                                            bool(rule and rule.action == "RATE_LIMIT"))
            if det.label == "BENIGN" and action in ("BLOCK", "RATE_LIMIT") and det.threat_score < self.engine.threshold:
                action = "MONITOR"  # guard-rail: never hard-block what the detector calls benign
            if det.label == "ANOMALY" and action == "BLOCK" and det.threat_score < 0.95:
                action = "MONITOR"  # unknown-pattern alerts go to an analyst unless extremely anomalous
            if not seg_ok and self.segmentation_mode == "enforce":
                action = "BLOCK"
            # threat-intel override: a flow touching a known-bad indicator is blocked outright
            intel_hits = self.intel.match({"src_ip": src, "dst_ip": dst, "sni": row.get("sni", "")}) if self.intel else []
            if intel_hits:
                action = "BLOCK"
                self.stats["intel_blocks"] += 1
                if user and user != "-":
                    self.ueba.profile(user).threat = max(self.ueba.profile(user).threat, 0.9)
            ev = {**base, "type": "flow", "label": det.label, "confidence": round(det.confidence, 4),
                  **({"threat_intel": intel_hits} if intel_hits else {}),
                  "threat_score": round(det.threat_score, 4), "anomaly_score": round(det.anomaly_score, 3),
                  "members": det.members, "probs": det.probs, "encrypted_verdict": det.encrypted_verdict,
                  "user_risk": ent_risk, "action": action, "q_values": q, "severity": SEVERITY.get(det.label, "high"),
                  "segmentation": {"allowed": seg_ok, "detail": seg_why}, "latency_ms": round(ai_ms, 3)}
            if not seg_ok:
                self.stats["segmentation_violations"] += 1
                ev["severity"] = ev["severity"] if det.label != "BENIGN" else "low"
            # 6) XAI for anything flagged
            flagged = det.label != "BENIGN"
            ev["model_version"] = getattr(self.engine, "manifest", {}).get("model_version")
            if flagged and self.flow_model:     # enough to reproduce the score later
                ev["model_threshold"] = self.engine.threshold
                ev["model_inputs"] = dict(zip(FLOW_FEATURES, (round(float(v), 5) for v in X[i])))
            if flagged and self.explain_flagged:
                try:
                    ctx = pd.DataFrame(list(self.ctx_df))
                    x = self.engine.explain_row(X[i], det.label) if self.flow_model else explain(self.engine, df.iloc[[i]], seqs[i], target=det.label if det.label in ATTACK_CLASSES else None,
                                context=pd.concat([ctx, df.iloc[[i]]], ignore_index=True))
                    ev["explanation"] = x
                    ev["rationale"] = x["rationale"]
                except Exception as e:  # never let XAI break enforcement
                    ev["rationale"] = f"{det.label} (explanation failed: {e})"
            # 7) enforcement + SOAR
            if action == "BLOCK" and flagged:
                pb = self.soar.select(det.label, det.confidence if det.label != "ANOMALY" else det.threat_score)
                if pb:
                    run = self.soar.run(pb, ev)
                    ev["playbook"] = {"id": pb.pb_id, "name": pb.name, "run_id": run.run_id,
                                      "duration_ms": run.duration_ms, "status": run.status, "steps": [dict(s) for s in run.steps]}
                    self.stats["playbooks_run"] += 1
                    states = [s["status"] for s in run.steps if s["action"].startswith(("block_", "isolate_"))]
                    if "error" in states:
                        self.stats["enforcement_failures"] += 1
                        ev["enforcement"] = "failed"
                    elif "ok" in states or "simulated" in states:
                        self.stats["blocked"] += 1
                        ev["enforcement"] = "enforced" if "ok" in states else "simulated"
                    else:
                        ev["enforcement"] = ("awaiting_approval" if "awaiting_approval" in states else "suppressed")
                else:
                    ev.update(self._auto_rule(ml=True, label=det.label, action="BLOCK", src_ip=src, dst_ip=dst,
                                              reason=f"{det.label} (policy)",
                                              source="rl", ttl_seconds=1800))
            elif action == "BLOCK":  # segmentation / threat-intel enforcement
                reason = "threat-intel match" if ev.get("threat_intel") else f"{det.label} (segmentation)"
                ev.update(self._auto_rule(action="BLOCK", src_ip=src, dst_ip=dst, reason=reason, ttl_seconds=3600,
                                          source="intel" if ev.get("threat_intel") else "segmentation"))
            elif action == "RATE_LIMIT":
                ev.update(self._auto_rule(ml=True, label=det.label, action="RATE_LIMIT", src_ip=src, reason=f"{det.label} (policy)",
                                          source="rl", ttl_seconds=600))
            elif action == "MONITOR":
                self.stats["monitored"] += 1
            else:
                self.stats["allowed"] += 1
            if flagged:
                self.stats["threats"] += 1
                if "ground_truth" in base:
                    self.stats["tp" if base["ground_truth"] != "BENIGN" else "fp"] += 1
            elif "ground_truth" in base:
                self.stats["fn" if base["ground_truth"] != "BENIGN" else "tn"] += 1
            self.soar.recent_flows.append({k: base[k] for k in ("flow_id", "ts", "src_ip", "dst_ip", "dst_port")} |
                                          {"label": det.label})
            # 8) bookkeeping for dashboard
            self.class_counts[det.label] += 1
            self.timeline[int(ts // 60)][det.label] += 1
            if flagged:
                self.heat[(base["dst_segment"] if base["src_segment"] == "internet" else base["src_segment"], det.label)] += 1
            e = self.edges.setdefault((src, dst), {"count": 0, "threat": 0.0, "label": "BENIGN"})
            e["count"] += 1
            if det.threat_score > e["threat"]:
                e["threat"], e["label"] = det.threat_score, det.label
            # audit every flagged/acted flow, plus a small sample of benign ALLOWs so that the
            # offline-RL trainer (ngfw.rl.offline) has negative examples, not only threats
            if flagged or action != "ALLOW" or (self.audit_benign_rate and np.random.random() < self.audit_benign_rate):
                self.audit.append({k: v for k, v in ev.items() if k != "members"})
                self.siem.send(ev)
            events.append(self._event(ev))
        # caller-supplied timestamps and spoofed sources must not grow these without limit
        this_minute = int(time.time() // 60)
        for m in [m for m in self.timeline if not this_minute - 1440 <= m <= this_minute + 5]:
            del self.timeline[m]
        if len(self.src_alerts) > 20000:
            self.src_alerts = Counter(dict(self.src_alerts.most_common(10000)))
        if len(self.edges) > 3000:  # keep topology bounded
            for k in sorted(self.edges, key=lambda k: self.edges[k]["count"])[:1000]:
                del self.edges[k]
        return events

    def _audit_minutely(self, key: tuple, ev: dict) -> None:
        """Audit repeated decisions once a minute per key, so a flood cannot fill the disk."""
        minute = int(time.time() // 60)
        if self._audit_seen.get(key) == minute:
            return
        if len(self._audit_seen) > 5000:
            self._audit_seen = {k: m for k, m in self._audit_seen.items() if m == minute}
        self._audit_seen[key] = minute
        self.audit.append({**ev, "repeats_summarised_per_minute": True})

    def _observation(self, sensor: str, o: dict) -> None:
        """Apply the rules to something a sensor saw while connections were still open."""
        src, now = o["src_ip"], time.time()
        if self.hosts.is_trusted(src) or self.fw.is_mgmt(src):
            return
        v = self.protect.observed(o["kind"], o["count"], o["seconds"], o.get("dst_ip") or "", o.get("dst_port") or 0)
        key = (src, v.detector) if v else None
        if v is None or now - self._observed_at.get(key, 0) < 60:     # sensors repeat this every few seconds
            return
        if len(self._observed_at) > 5000:
            self._observed_at = {k: t for k, t in self._observed_at.items() if now - t < 60}
        self._observed_at[key] = now
        outcome = ({"enforcement": "alert_only"} if v.action == "MONITOR" else
                   self._auto_rule(action=v.action, label=v.label, src_ip=src, reason=v.reason, source="protection",
                                   ttl_seconds=v.ttl_seconds))
        ev = {"type": "flow", "flow_id": f"sensor-{time.time_ns():x}", "ts": now, "src_ip": src,
              "dst_ip": o.get("dst_ip"), "dst_port": o.get("dst_port") or 0, "user": "-", "bytes": 0.0, "sensor": sensor,
              "src_segment": self.pdp.segment_of(src), "dst_segment": self.pdp.segment_of(o.get("dst_ip") or ""),
              "label": v.label, "action": v.action, "severity": "high", "detector": v.detector, "confidence": 1.0,
              "threat_score": 1.0, "rationale": f"deterministic protection — {v.reason}", **outcome}
        self.stats["threats"] += 1
        self.class_counts[v.label] += 1
        self.audit.append(ev)
        self.siem.send(ev)
        self._event(ev)

    def record_sensor(self, by: str, sensor: str, kind: str, stats: dict, decisions: list[dict],
                      observations: list[dict] = ()) -> None:
        """Store a sensor's health, and audit what it decided in the packet path."""
        now = time.time()
        with self.process_lock:
            old = self.sensors.get(sensor, {})
            rec = {"sensor": sensor, "kind": kind, "reported_by": by, "last_report": now, "stats": stats}
            self.sensors[sensor] = rec
            if len(self.sensors) > 200:
                del self.sensors[min(self.sensors, key=lambda k: self.sensors[k]["last_report"])]

            def grew(prefix: str) -> dict:
                before = old.get("stats", {})
                out = {}
                for k, v in stats.items():
                    was = before.get(k, 0)
                    if k.startswith(prefix) and v > (was if v >= was else 0):   # lower means it restarted
                        out[k] = v - was if v >= was else v
                return out

            for o in observations:
                self._observation(sensor, o)
            over = grew("uninspected_overload").get("uninspected_overload")
            if over:
                ev = {"type": "admin", "action": "SENSOR_OVERLOADED", "by": "system", "ts": now, "severity": "high",
                      "sensor": sensor, "rationale": f"{sensor} was overloaded: {over} packet(s) passed without "
                      "inspection. Existing blocks still applied, but scans and SYN floods may have been missed."}
                self._audit_minutely(("sensor-overload", sensor), ev)
                self._event(ev)
            missed = grew("uninspected_")
            if missed:
                detail = ", ".join(f"{n} {k[12:].replace('_', ' ')}" for k, n in sorted(missed.items()))
                ev = {"type": "sensor", "label": "UNINSPECTED", "action": "ALLOW", "severity": "low", "ts": now,
                      "sensor": sensor, "enforcement": "not_inspected", "rationale":
                      f"{sensor} let through or could not analyse: {detail} packet(s). Address rules still apply."}
                self._audit_minutely(("sensor-uninspected", sensor), ev)
                self._event(ev)
            lost = {**grew("flows_lost"), **grew("flows_refused"), **grew("events_lost")}
            if lost:
                self.record_admin("system", "SENSOR_DATA_LOST", f"{sensor} lost data: {lost}", "high", sensor=sensor)
            for d in decisions:
                ev = {"type": "flow", "flow_id": f"inline-{time.time_ns():x}", "severity": "high", "confidence": 1.0,
                      "threat_score": 1.0, "dst_ip": None, "dst_port": 0, "user": "-", "bytes": 0.0, "sensor": sensor,
                      "src_segment": self.pdp.segment_of(d["src_ip"]), "dst_segment": "?", **d,
                      "rationale": f"inline protection — {d['reason']}" +
                                   (f" ({d['detail']})" if d.get("detail") else "")}
                self.stats["threats"] += 1
                if d["enforcement"] == "enforced":
                    self.stats["protection_blocks"] += 1
                    self.stats["rate_limited" if d["action"] == "RATE_LIMIT" else "blocked"] += 1
                elif d["enforcement"] == "failed":
                    self.stats["enforcement_failures"] += 1
                elif d["enforcement"] == "suppressed":
                    self.stats["suppressed"] += 1
                self.class_counts[d["label"]] += 1
                self.audit.append(ev)
                self.siem.send(ev)
                self._event(ev)

    def sensor_status(self) -> list[dict]:
        now = time.time()
        return [{**s, "age_s": round(now - s["last_report"], 1), "stale": now - s["last_report"] > 30}
                for s in sorted(list(self.sensors.values()), key=lambda s: s["sensor"])]

    def record_admin(self, by: str, action: str, detail: str, severity: str = "info", **fields) -> dict:
        """Audit and publish one administrative action."""
        ev = {"type": "admin", "action": action, "by": by, "ts": time.time(), "severity": severity,
              "rationale": detail, **fields}
        self.audit.append(ev)
        self.siem.send(ev)
        return self._event(ev)

    # ------------------------------------------------------------------ operator rule changes
    def _record_change(self, by: str, op: str, before: dict | None, after: dict | None) -> dict:
        change = {"id": f"chg-{time.time_ns():x}", "ts": time.time(), "by": by, "op": op,
                  "before": before, "after": after}
        if self.store is not None:
            self.store.hset("fw_changes", change["id"], change, ttl=90 * 86400)
        rule = after or before
        self.record_admin(by, f"RULE_{op.upper()}", f"{by} {op} rule {rule['rule_id']} ({rule['action']})",
                          severity="medium", change_id=change["id"], before=before, after=after,
                          src_ip=rule.get("src_ip"), dst_ip=rule.get("dst_ip"))
        return change

    def rule_changes(self, limit: int = 100) -> list[dict]:
        rows = self.store.hvals("fw_changes") if self.store is not None else []
        return sorted(rows, key=lambda c: -c["ts"])[:limit]

    def add_rule(self, rule: Rule, by: str) -> Rule:
        with self.process_lock:
            same = next((r for r in self.fw.list() if Rule.from_dict(r).selector == rule.selector), None)
            out = self.fw.add(rule, strict=True)
            self._record_change(by, "updated" if same else "created", same, out.to_dict())
            return out

    def remove_rule(self, rule_id: str, by: str) -> bool:
        with self.process_lock:
            before = self.fw.get(rule_id)
            if before is None or not self.fw.remove(rule_id, strict=True):
                return False
            self._record_change(by, "deleted", before.to_dict(), None)
            return True

    def edit_rule(self, rule_id: str, rule: Rule, by: str) -> Rule | None:
        """Replace a rule. The old rule stays until its replacement is confirmed."""
        with self.process_lock:
            old = self.fw.get(rule_id)
            if old is None:
                return None
            before = old.to_dict()
            if old.selector == rule.selector:       # only expiry or reason changed
                self.fw.remove(rule_id, strict=True)
                try:
                    out = self.fw.add(rule, strict=True)
                except Exception:
                    self.fw.add(Rule.from_dict(before))
                    raise
            else:
                out = self.fw.add(rule, strict=True)
                self.fw.remove(rule_id, strict=True)
            self._record_change(by, "updated", before, out.to_dict())
            return out

    def rollback_change(self, change_id: str, by: str) -> dict | None:
        """Undo one change, as a new recorded change. Refuses if the rule changed again since."""
        with self.process_lock:
            c = next((x for x in self.rule_changes(10**6) if x["id"] == change_id), None)
            if c is None:
                return None
            before, after = c["before"], c["after"]
            if after and self.fw.get(after["rule_id"]) is None:
                raise RuleError("the rule from this change no longer exists, so there is nothing to undo")
            if before is None:
                self.remove_rule(after["rule_id"], by)
            else:
                old = Rule.from_dict({**before, "created": time.time()})
                if after:
                    self.edit_rule(after["rule_id"], old, by)
                else:
                    self.add_rule(old, by)
            return c

    def housekeeping(self) -> dict:
        """Run every few seconds by the API and workers, whether or not the simulator runs."""
        # These come first and need no process lock. A slow or stuck model holds that lock, and must
        # not stop rules from expiring, the emergency stop from applying, or kernel repairs.
        self.audit.flush()      # records that could not be written earlier
        expired = self.fw.expire()
        self._record_states()
        if not self.process_lock.acquire(timeout=5):
            raise TimeoutError("traffic analysis has not finished a batch for over 5 seconds; "
                               "firewall rules are still being maintained")
        try:
            return self._housekeeping(expired)
        finally:
            self.process_lock.release()

    def _housekeeping(self, expired: int) -> dict:
        status = self.fw.status()
        if status["healthy"] != self._last_health:
            if self._last_health is not None or not status["healthy"]:
                self.record_admin("system", "ENFORCEMENT_RECOVERED" if status["healthy"] else "ENFORCEMENT_FAILURE",
                                  "enforcement is healthy again" if status["healthy"]
                                  else str(status["kernel_error"] or status["state_error"]),
                                  severity="info" if status["healthy"] else "critical")
            self._last_health = status["healthy"]
        if self.store is not None:
            self.store.sweep()
        if self.store is not None and time.time() - self._ueba_saved > 60:
            self.store.hset("ueba", "snapshot", self.ueba.snapshot())
            self._ueba_saved = time.time()
        self.last_housekeeping = time.time()
        pruned = self.protect.housekeeping()
        revoked = self.pdp.reevaluate_sessions()
        for r in revoked:
            ev = {"type": "zt_session_revoked", "severity": "medium", "ts": time.time(), **r}
            self.audit.append(ev)
            self._event(ev)
        return {"expired_rules": expired, "revoked_sessions": len(revoked), "pruned_protection_sources": pruned}

    def _record_states(self) -> None:
        """Audit every rule and approval that changed state, whoever or whatever changed it."""
        if self.fw.state_error:     # rules missing because the store is down have not been removed
            return
        approvals = self.safety.all_approvals() if self.safety else []
        for c in self.lifecycle.observe(self.fw.list(), approvals):
            bad = c["to"] == "ENFORCEMENT_FAILED" or not c["valid"]
            ev = {"type": "rule_state", "severity": "critical" if not c["valid"] else "high" if bad else "info",
                  "rationale": f"{c['action']} {c['id']}: {c['from'] or 'new'} to {c['to']}" +
                  ("" if c["valid"] else " (this change is not valid: please investigate)"), **c}
            self.audit.append(ev)
            if bad:
                self.siem.send(ev)
            self._event(ev)

    # ------------------------------------------------------------------ admin host management
    def _rules_for(self, ip: str) -> list[dict]:
        return [r for r in self.fw.list() if ip in (r["src_ip"], r["dst_ip"])]

    def _blocking_rules_for(self, ip: str) -> list:
        return [r for r in list(self.fw.rules.values())
                if r.action in ("BLOCK", "ISOLATE") and ip in (r.src_ip, r.dst_ip)]

    def host_inventory(self) -> list[dict]:
        """Every host the firewall has seen, enriched with trust + current enforcement status."""
        trusted = self.hosts.refresh_trusted()
        self.fw._refresh()
        blocked_src = {r.src_ip for r in self.fw.rules.values() if r.action in ("BLOCK", "ISOLATE")}
        isolated = {r.src_ip for r in self.fw.rules.values() if r.action == "ISOLATE"}
        out = []
        for h in self.hosts.records():
            ip = h["ip"]
            trusted_f = ip in trusted
            blocked_f = ip in blocked_src
            status = ("trusted" if trusted_f else "isolated" if ip in isolated else "blocked" if blocked_f
                      else "threat" if h["max_threat"] >= self.engine.threshold else "active")
            out.append({**h, "trusted": trusted_f, "blocked": blocked_f,
                        "isolated": ip in isolated, "status": status, "rules": self._rules_for(ip)})
        out.sort(key=lambda d: (not d["blocked"], not d["isolated"], -d["max_threat"], -d["last_seen"]))
        return out

    @staticmethod
    def _host(ip: str) -> str:
        net = parse_network(ip, "host")
        if net.prefixlen != net.max_prefixlen:
            raise RuleError("host must be a single IP address")
        return str(net.network_address)

    def _clear_blocks(self, ip: str, by: str) -> list[str]:
        removed = [r.rule_id for r in self._blocking_rules_for(ip)]
        for rid in removed:
            self.remove_rule(rid, by)
        return removed

    def trust_host(self, ip: str, by: str = "admin") -> dict:
        """Mark a host safe: clear its block rules first, then add it to the allowlist."""
        ip = self._host(ip)
        with self.process_lock:
            removed = self._clear_blocks(ip, by)
            rec = self.hosts.trust(ip, by=by)
            self.record_admin(by, "TRUST", f"{by} marked {ip} trusted; removed {len(removed)} block rule(s)",
                              src_ip=ip)
        return {**rec, "ip": ip, "trusted": True, "removed_rules": removed}

    def untrust_host(self, ip: str, by: str = "admin") -> dict:
        ip = self._host(ip)
        ok = self.hosts.untrust(ip)
        self.record_admin(by, "UNTRUST", f"{by} removed {ip} from the allowlist", src_ip=ip)
        return {"ip": ip, "trusted": False, "was_trusted": ok}

    def block_host(self, ip: str, by: str = "admin", isolate: bool = False, reason: str = "") -> dict:
        """Block or isolate a host until removed. Raises if the kernel does not accept the rule."""
        ip = self._host(ip)
        action = "ISOLATE" if isolate else "BLOCK"
        with self.process_lock:
            rule = self.add_rule(Rule(action, src_ip=ip, reason=reason or f"admin {action.lower()}",
                                      source=f"admin:{by}", ttl_seconds=None), by)
            self.hosts.untrust(ip)      # only once the block is really in place
            self.record_admin(by, action, f"{by} marked {ip} harmful → {action}", severity="high",
                              src_ip=ip, rule_id=rule.rule_id)
            self.stats["admin_blocks"] += 1
        return {"ip": ip, "blocked": True, "isolated": isolate, "rule_id": rule.rule_id,
                "enforcement": self.fw.enforcement(rule.rule_id)}

    def unblock_host(self, ip: str, by: str = "admin") -> dict:
        ip = self._host(ip)
        removed = self._clear_blocks(ip, by)
        self.record_admin(by, "UNBLOCK", f"{by} unblocked {ip} ({len(removed)} rule(s) removed)", src_ip=ip)
        return {"ip": ip, "blocked": False, "removed_rules": removed}

    def forget_host(self, ip: str, by: str = "admin") -> dict:
        """Remove a host from the inventory and drop its block rules and trust entry."""
        ip = self._host(ip)
        removed = self._clear_blocks(ip, by)
        self.hosts.untrust(ip)
        existed = self.hosts.forget(ip)
        self.record_admin(by, "FORGET", f"{by} removed {ip} from the inventory", src_ip=ip)
        return {"ip": ip, "forgotten": existed, "removed_rules": removed}

    # ------------------------------------------------------------------ read models
    def summary(self) -> dict:
        s = self.stats
        lat = np.array(self.latencies) if self.latencies else np.array([0.0])
        tp, fp, fn, tn = s["tp"], s["fp"], s["fn"], s["tn"]
        return {
            "uptime_s": round(time.time() - self.started, 1),
            "flows": s["flows"], "threats": s["threats"], "blocked": s["blocked"], "rate_limited": s["rate_limited"],
            "monitored": s["monitored"], "allowed": s["allowed"], "dropped_by_rule": s["dropped_by_rule"],
            "playbooks_run": s["playbooks_run"], "segmentation_violations": s["segmentation_violations"],
            "active_rules": len(self.fw.rules), "active_sessions": len(self.pdp.sessions),
            "hosts_seen": self.hosts.count(), "trusted_hosts": len(self.hosts.refresh_trusted()),
            "trusted_allows": s["trusted_allows"], "admin_blocks": s["admin_blocks"],
            "latency_ms_p50": round(float(np.percentile(lat, 50)), 3),
            "latency_ms_p99": round(float(np.percentile(lat, 99)), 3),
            "live_precision": round(tp / (tp + fp), 4) if tp + fp else None,
            "live_recall": round(tp / (tp + fn), 4) if tp + fn else None,
            "live_fpr": round(fp / (fp + tn), 4) if fp + tn else None,
            "class_counts": dict(self.class_counts),
            "policy": "DQN agent" if self.agent else "threshold",
            "audit_records": self.audit.count,
            "protection": {"blocks": s["protection_blocks"], "by_detector": dict(self.protect.stats),
                           "tracked_sources": self.protect.tracked_sources},
            "model_errors": s["model_errors"], "suppressed": s["suppressed"],
            "enforcement_failures": s["enforcement_failures"], "enforcement": self.fw.status(),
            "sensors": self.sensor_status(),
        }

    def timeline_series(self, minutes: int = 30) -> list[dict]:
        now = int(time.time() // 60)
        return [{"minute": m * 60, **{c: self.timeline.get(m, Counter()).get(c, 0) for c in ATTACK_CLASSES + ["ANOMALY"]}}
                for m in range(now - minutes + 1, now + 1)]

    def heatmap(self) -> list[dict]:
        return [{"segment": k[0], "label": k[1], "count": v} for k, v in self.heat.items()]

    def topology(self, limit: int = 150) -> dict:
        top = sorted(self.edges.items(), key=lambda kv: (-kv[1]["threat"], -kv[1]["count"]))[:limit]
        nodes = {}
        for (s, d), e in top:
            for ip in (s, d):
                n = nodes.setdefault(ip, {"id": ip, "segment": self.pdp.segment_of(ip), "threat": 0.0, "flows": 0,
                                          "isolated": False})
                n["threat"] = max(n["threat"], e["threat"])
                n["flows"] += e["count"]
        for r in self.fw.rules.values():
            if r.action == "ISOLATE" and r.src_ip in nodes:
                nodes[r.src_ip]["isolated"] = True
        return {"nodes": list(nodes.values()),
                "links": [{"source": s, "target": d, **e} for (s, d), e in top]}
