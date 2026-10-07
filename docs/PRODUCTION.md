# CogniSecure — Production Guide

This document covers everything added to take CogniSecure from a single-process prototype to a
scalable, secured, deployable service. It maps to the gaps identified in the original review.

## 1. Run the scaled stack

```bash
# API + dashboard + Redis + 3 stateless workers + Prometheus + Grafana + Envoy PEP
JWT_SECRET=$(openssl rand -hex 32) BOOTSTRAP_ADMIN=admin:$(openssl rand -hex 8) \
  docker compose -f docker-compose.prod.yml up --build --scale worker=3
```

* API + dashboard: http://localhost:8000  (metrics at `/metrics`, docs at `/docs`)
* Grafana: http://localhost:3000  · Prometheus: http://localhost:9090
* Envoy-protected app entrypoint (Zero Trust ext_authz): http://localhost:8080

On Kubernetes: `helm install cognisecure deploy/helm/cognisecure` (workers autoscale 2→10 on CPU).

## 2. Architecture in production

```
collectors ─► Redis Stream bus ─► [stateless worker × N] ─┐
 (Zeek/Suricata/pcap/API)          each: ONNX ensemble     ├─► shared Redis state
                                   + pipeline + safety     │    (rules, sessions, UEBA,
 Envoy (ext_authz) ─► API/PDP ◄────────────────────────────┘     grants, approvals, rate limits)
                       │
                       └─► Prometheus /metrics ─► Grafana ; JSON logs ─► SIEM
```

Flows are partitioned by source IP (`ngfw/state/bus.py`) so each source's flows land on one
worker, keeping the graph model and per-source counters consistent. State lives in Redis
(`ngfw/state/store.py`), so any worker can serve reads and program enforcement, and rules carry
native TTLs. Swap Redis Streams for Kafka by keeping the same `publish/consume` interface.

## 3. Serving path (ONNX)

`python -m ngfw.serving.onnx_export --model artifacts/model` exports CNN/LSTM/Transformer/AE to
ONNX (verified within 1e-6 of PyTorch). Workers run `OnnxDetectionEngine`; the GNN stays in
PyTorch (dynamic per-window graph). Throughput/latency: `python -m scripts.loadtest`. Numbers in
`docs/RESULTS.md §4`.

> The stacking meta-learner was trained with the GNN member, so the ONNX path runs the GNN to
> match it. A GNN-free max-throughput worker needs a meta-learner retrained without the GNN
> member (`DetectionEngine.train(..., members=[...] without "gnn")`).

## 4. Security (`ngfw/security/`)

* **Auth**: `POST /api/v1/auth/token` (local users, bcrypt) or an external **OIDC** issuer
  (`OIDC_ISSUER` / `OIDC_JWKS_URL`). Machine clients use **API keys** (`x-api-key`).
* **RBAC**: `viewer` < `analyst` < `admin`. Reads are open to any authenticated principal;
  editing rules/policy needs `admin`; approving actions needs `analyst`. Every mutating
  endpoint declares its role. Set `AUTH_DISABLED=1` only for local demos.
* **Rate limiting**: per-client token buckets (tight on auth/writes) via middleware.
* **CORS**: locked to `CORS_ORIGINS`; `*` only outside `NGFW_ENV=prod`.

## 5. Safe automation (`ngfw/soar/safety.py`)

* **Modes** (`NGFW_MODE`, or `POST /api/v1/safety/mode`): `shadow` (decide + log, never enforce),
  `assisted` (auto-execute safe actions, queue destructive ones for approval), `autonomous`
  (auto within guardrails).
* **Guardrails**: never auto-isolate/block protected assets (DBs, DCs), blast-radius cap
  (≤5 isolations / 5 min), allow-list, per-minute block cap.
* **Approvals**: `GET /api/v1/approvals`, `POST /api/v1/approvals/{id}/approve|reject`
  (Slack-integrable). **Rollback**: `POST /api/v1/soar/rollback/{incident}`.

## 6. MLOps (`ngfw/mlops/`)

* **Drift**: `DriftBaseline.fit` on training data, `DriftMonitor` computes PSI on live traffic;
  PSI > 0.2 on ≥3 features recommends retraining.
* **Registry + shadow**: `ModelRegistry` versions models; `ShadowComparator` runs a candidate
  next to production and measures disagreement before promotion.
* **Offline RL**: `python -m ngfw.rl.offline` retrains the response policy from the audit log
  with CQL; runs in shadow mode before activation. (Log a sample of benign ALLOWs —
  `AUDIT_BENIGN_RATE` — so the policy has negatives, not only threats.)
* **Metrics**: Prometheus counters/histograms/gauges at `/metrics`; JSON logs with `JSON_LOGS=1`.

## 7. Integrations

* **Threat intel** (`ngfw/integrations/threatintel.py`): STIX/TAXII 2.1, MISP, or a static
  indicator file (`INTEL_STATIC`). A flow touching a listed IOC is blocked and the actor's risk
  raised.
* **Zero Trust PEP** (`ngfw/integrations/ext_authz.py` + `deploy/envoy-ext-authz.yaml`): Envoy
  calls `/authz/*` per request → ALLOW (200) / STEP_UP (401+MFA) / DENY (403).
* **Ticketing / Slack / posture** (`ngfw/integrations/connectors.py`): Jira/ServiceNow/TheHive,
  Slack approvals, MDM/EDR posture webhook (`POST /api/v1/posture`).
* **SIEM** (`ngfw/integrations/siem.py`): Splunk HEC, Elasticsearch, Microsoft Sentinel, webhook.

All integrations are env-configured and no-op when unset, so the system runs fully offline.

## 8. Federated learning over the network (`ngfw/federated/`)

```bash
python -m ngfw.federated.certs --nodes bank hospital ministry   # mint CA + mTLS certs
python -m scripts.federated_network --rounds 12                 # coordinator + 3 mTLS clients
```

Real HTTPS + mutual TLS (unenrolled clients rejected at the TLS layer), X25519 ECDH pairwise-mask
secure aggregation (coordinator never sees an individual unmasked update), norm clipping + optional
DP. Results in `docs/RESULTS.md §5`.

## 9. Compliance (`ngfw/compliance/retention.py`)

Retention policy with a legal minimum (CERT-In 180-day figure), keyed-HMAC pseudonymisation of
personal identifiers for DPDP-compliant exports, a 6-hour CERT-In incident clock, and a
retention-aware audit compaction that preserves the hash chain. **Verify the exact obligations
against the current official CERT-In / DPDP texts before relying on the numbers** — this is a
configurable controls scaffold, not legal advice.

## 10. Real enforcement

Set `NGFW_BACKEND=nftables` (needs `NET_ADMIN`) to program the `inet cognisecure` table for real,
and `NGFW_SEGMENTATION=enforce` to drop disallowed east-west traffic. The AI tier is a decision
plane; for line-rate enforcement push the resulting rules to XDP/eBPF or DPDP in the data plane.

## What is still out of scope

Problem-space adversarial attacks (crafting real evasive packets) and adversarial training;
a hardware data-plane integration; and a production IdP/MDM tenant. These are the honest
next steps beyond a capstone.
