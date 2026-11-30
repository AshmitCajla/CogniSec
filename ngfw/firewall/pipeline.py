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
from ..data.schema import ATTACK_CLASSES, SEQ_CHANNELS, SEQ_LEN
from ..integrations.siem import SiemForwarder
from ..rl.agent import ACTIONS, CRITICALITY, DQNAgent, make_state
from ..soar.playbooks import SOAREngine
from ..xai.explain import explain
from ..zerotrust.pdp import PolicyDecisionPoint
from ..zerotrust.ueba import UEBA
from .enforcer import Enforcer, Rule, RuleError
from .hosts import HostRegistry
from .protections import ProtectionConfig, ProtectionEngine

log = logging.getLogger("ngfw.pipeline")

SEVERITY = {"BENIGN": "info", "PORTSCAN": "medium", "DOS": "high", "DDOS": "high", "BRUTEFORCE": "high",
            "WEB_ATTACK": "high", "BOTNET_C2": "critical", "EXFILTRATION": "critical", "MALWARE_DELIVERY": "critical",
            "DNS_TUNNEL": "critical", "LATERAL_MOVEMENT": "critical", "ANOMALY": "high"}


class NGFW:
    def __init__(self, engine, policy_path: str, audit_path: str = "artifacts/audit.jsonl",
                 rl_path: str | None = None, backend: str = "dryrun", segmentation_mode: str = "monitor",
                 context_window: int = 128, explain_flagged: bool = True, store=None, safety=None,
                 metrics: bool = False, intel=None):
        self.engine = engine
        self.store = store
        self.intel = intel  # optional ThreatIntel: known-bad IP/domain fast path + risk boost
        self.ueba = UEBA()
        self.pdp = PolicyDecisionPoint(policy_path, self.ueba)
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
        self.siem = SiemForwarder()
        self.safety = safety
        self.soar = SOAREngine(self.fw, self.pdp, self.siem, safety=safety)
        self.audit = AuditLog(audit_path)
        self.agent = DQNAgent.load(rl_path) if rl_path and os.path.exists(rl_path) else None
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

    def _auto_rule(self, **kw) -> dict:
        """The only way the pipeline may create a rule. Returns what really happened.

        ``enforcement`` is enforced | simulated | failed | suppressed; only the first two count
        towards the blocked and rate-limited totals.
        """
        try:
            rule = Rule(**kw)
            if self.safety is not None:
                # destination-only rules act on the destination; otherwise the source is affected
                ok, why = self.safety.gate_rule(rule.action, [rule.src_ip or rule.dst_ip])
                if not ok:
                    self.stats["suppressed"] += 1
                    return {"enforcement": "suppressed", "enforcement_detail": why}
            rule = self.fw.add(rule)
        except RuleError as e:
            self.stats["suppressed"] += 1
            return {"enforcement": "suppressed", "enforcement_detail": str(e)}
        state = self.fw.enforcement(rule.rule_id)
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
        seqs = seqs if seqs is not None else np.zeros((len(df), SEQ_LEN, SEQ_CHANNELS), np.float32)
        t0 = time.perf_counter()
        # 0) admin allowlist: trusted sources are never blocked or inspected for enforcement
        trusted = self.hosts.refresh_trusted()
        trusted_idx = {i for i in range(len(df)) if str(df.iloc[i]["src_ip"]) in trusted} if trusted else set()
        # 1) fast path: existing firewall rules
        verdict_rule: list[Rule | None] = [self.fw.check(str(r.src_ip), str(r.dst_ip), int(r.dst_port))
                                           for r in df[["src_ip", "dst_ip", "dst_port"]].itertuples()]
        live = [i for i, r in enumerate(verdict_rule)
                if i not in trusted_idx and (r is None or r.action not in ("BLOCK", "ISOLATE"))]
        # 1b) deterministic protection fast-path (scans/floods/brute-force) — runs before the AI
        # engine on behaviour alone. A tripped flow is enforced and skips model inference entirely.
        prot: dict[int, object] = {}
        for i in live:
            row = df.iloc[i]
            v = self.protect.check(str(row["src_ip"]), str(row["dst_ip"]), int(row["dst_port"]),
                                   row, ts=float(row.get("ts", time.time())))
            if v is not None:
                prot[i] = v
        live = [i for i in live if i not in prot]
        # 2) AI detection on live flows, with recent flows as graph context for the GNN
        dets = {}
        self._model_failed = False
        if live:
            batch_df, batch_seq = df.iloc[live], seqs[live]
            ctx_n = len(self.ctx_df)
            full_df = pd.concat([pd.DataFrame(list(self.ctx_df)), batch_df], ignore_index=True) if ctx_n else batch_df
            full_seq = np.concatenate([np.stack(list(self.ctx_seq)), batch_seq]) if ctx_n else batch_seq
            try:
                out = self.engine.predict(full_df, full_seq)[ctx_n:]
                dets = dict(zip(live, out))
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
                events.append(self._event(ev))
                continue
            rule = verdict_rule[i]
            # 1b) deterministic protection trip: enforce by source and skip the AI engine
            if i in prot:
                v = prot[i]
                outcome = self._auto_rule(action=v.action, src_ip=src, reason=v.reason, source="protection",
                                          ttl_seconds=v.ttl_seconds)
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
                          "rule_id": rule.rule_id, "rationale": f"matched {rule.source} rule: {rule.reason}"}
                else:  # fail-safe: model unavailable — surface the flow instead of silently allowing it
                    self.stats["monitored"] += 1
                    ev = {**base, "type": "flow", "label": "UNINSPECTED", "action": "MONITOR", "severity": "medium",
                          "rationale": "detection engine unavailable — deterministic layer enforced, flow logged"}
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
                                       threat_score=det.threat_score if det.label != "BENIGN" else 0.0)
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
            if flagged and self.explain_flagged:
                try:
                    ctx = pd.DataFrame(list(self.ctx_df))
                    x = explain(self.engine, df.iloc[[i]], seqs[i], target=det.label if det.label in ATTACK_CLASSES else None,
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
                                      "duration_ms": run.duration_ms, "steps": run.steps}
                    self.stats["playbooks_run"] += 1
                    states = [s["status"] for s in run.steps if s["action"].startswith(("block_", "isolate_"))]
                    if "error" in states:
                        self.stats["enforcement_failures"] += 1
                        ev["enforcement"] = "failed"
                    elif "ok" in states:
                        self.stats["blocked"] += 1
                        ev["enforcement"] = "enforced" if self.fw.live else "simulated"
                    else:
                        ev["enforcement"] = ("awaiting_approval" if "awaiting_approval" in states else "suppressed")
                else:
                    ev.update(self._auto_rule(action="BLOCK", src_ip=src, dst_ip=dst, reason=f"{det.label} (policy)",
                                              source="rl", ttl_seconds=1800))
            elif action == "BLOCK":  # segmentation / threat-intel enforcement
                reason = "threat-intel match" if ev.get("threat_intel") else f"{det.label} (segmentation)"
                ev.update(self._auto_rule(action="BLOCK", src_ip=src, dst_ip=dst, reason=reason, ttl_seconds=3600,
                                          source="intel" if ev.get("threat_intel") else "segmentation"))
            elif action == "RATE_LIMIT":
                ev.update(self._auto_rule(action="RATE_LIMIT", src_ip=src, reason=f"{det.label} (policy)",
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
        if len(self.edges) > 3000:  # keep topology bounded
            for k in sorted(self.edges, key=lambda k: self.edges[k]["count"])[:1000]:
                del self.edges[k]
        return events

    def housekeeping(self) -> dict:
        expired = self.fw.expire()
        pruned = self.protect.housekeeping()
        revoked = self.pdp.reevaluate_sessions()
        for r in revoked:
            self._event({"type": "zt_session_revoked", "severity": "medium", "ts": time.time(), **r})
        return {"expired_rules": expired, "revoked_sessions": len(revoked), "pruned_protection_sources": pruned}

    # ------------------------------------------------------------------ admin host management
    def _rules_for(self, ip: str) -> list[dict]:
        return [r.to_dict() for r in self.fw.rules.values() if ip in (r.src_ip, r.dst_ip)]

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

    def trust_host(self, ip: str, by: str = "admin") -> dict:
        """Mark a host safe: add to the allowlist and clear any block/isolate rules on it."""
        rec = self.hosts.trust(ip, by=by)
        removed = [r.rule_id for r in self._blocking_rules_for(ip)]
        for rid in removed:
            self.fw.remove(rid)
        ev = {"type": "admin", "action": "TRUST", "src_ip": ip, "by": by, "ts": time.time(),
              "severity": "info", "rationale": f"{by} marked {ip} trusted (safe); removed {len(removed)} block rule(s)"}
        self.audit.append(ev)
        self._event(ev)
        return {"ip": ip, "trusted": True, "removed_rules": removed, **rec}

    def untrust_host(self, ip: str, by: str = "admin") -> dict:
        ok = self.hosts.untrust(ip)
        self._event({"type": "admin", "action": "UNTRUST", "src_ip": ip, "by": by, "ts": time.time(),
                     "severity": "info", "rationale": f"{by} removed {ip} from the allowlist"})
        return {"ip": ip, "trusted": False, "was_trusted": ok}

    def block_host(self, ip: str, by: str = "admin", isolate: bool = False, reason: str = "") -> dict:
        """Mark a host harmful: install a persistent block (or isolate) rule and un-trust it."""
        self.hosts.untrust(ip)
        action = "ISOLATE" if isolate else "BLOCK"
        rule = self.fw.add(Rule(action, src_ip=ip, reason=reason or f"admin {action.lower()}",
                                source=f"admin:{by}", ttl_seconds=None))  # persistent until removed
        ev = {"type": "admin", "action": action, "src_ip": ip, "by": by, "ts": time.time(),
              "severity": "high", "rule_id": rule.rule_id,
              "rationale": f"{by} marked {ip} harmful → {action}"}
        self.audit.append(ev)
        self.siem.send(ev)
        self._event(ev)
        self.stats["admin_blocks"] += 1
        return {"ip": ip, "blocked": True, "isolated": isolate, "rule_id": rule.rule_id}

    def unblock_host(self, ip: str, by: str = "admin") -> dict:
        removed = [r.rule_id for r in self._blocking_rules_for(ip)]
        for rid in removed:
            self.fw.remove(rid)
        self._event({"type": "admin", "action": "UNBLOCK", "src_ip": ip, "by": by, "ts": time.time(),
                     "severity": "info", "rationale": f"{by} unblocked {ip} ({len(removed)} rule(s) removed)"})
        return {"ip": ip, "blocked": False, "removed_rules": removed}

    def forget_host(self, ip: str, by: str = "admin") -> dict:
        """Remove a host from the inventory and drop its rules + trust entry."""
        removed = [r.rule_id for r in self._blocking_rules_for(ip)]
        for rid in removed:
            self.fw.remove(rid)
        self.hosts.untrust(ip)
        existed = self.hosts.forget(ip)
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
