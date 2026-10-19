# CogniSecure — System Architecture

How the whole system works, component by component. This is the authoritative "how it works"
reference; for *why we built each piece and in what order* see [ROADMAP.md](ROADMAP.md), for the
honest production scorecard see [PRODUCTION_READINESS.md](PRODUCTION_READINESS.md), and for every
way to run it see [USAGE.md](USAGE.md).

---

## 1. The one-paragraph picture

CogniSecure is an **AI-driven next-generation firewall**. Traffic (real pcap/NetFlow/Zeek, or the
built-in simulator) becomes *flows*. Each flow passes through a layered decision pipeline: a
**rule fast-path**, a **deterministic protection engine**, a **five-model deep-learning
ensemble**, **Zero-Trust** micro-segmentation and **UEBA** risk, a **deep-RL response policy**,
and **SOAR** playbooks. The verdict becomes a real **nftables** rule in the kernel. Every decision
carries an **explainable-AI** rationale and lands in a **tamper-evident audit log**. An **admin
console** lets a human see every connected host and mark it safe or harmful. It runs as a single
demo process or as a scaled, secured, observable service.

---

## 2. Data flow

```mermaid
flowchart TD
    subgraph Sources
      A1[Network traffic<br/>pcap / NetFlow / Zeek] --> X[Flow extractor<br/>ngfw/capture/pcap_flows.py]
      A2[Traffic simulator<br/>ngfw/simulator.py]
      A3[Identity & access requests]
    end
    X --> P
    A2 --> P
    P[Pipeline<br/>ngfw/firewall/pipeline.py] --> T{Trusted?<br/>admin allowlist}
    T -- yes --> ALLOW0[ALLOW + log, skip inspection]
    T -- no --> R{Rule fast path<br/>Enforcer.check}
    R -- matched BLOCK/ISOLATE --> D1[Drop + log]
    R -- no match --> PROT{Deterministic<br/>protections}
    PROT -- scan/flood/brute --> D2[Block/Rate-limit + log]
    PROT -- clean --> SEG[Micro-segmentation<br/>PDP.path_allowed]
    SEG --> AI
    subgraph AI[AI detection engine – ngfw/models]
      CNN[1-D CNN] --> META
      LSTM[Bi-LSTM] --> META
      TR[Transformer] --> META
      GNN[E-GraphSAGE] --> META
      AE[Autoencoder] --> META
      META[Stacking meta-learner<br/>+ calibrated threshold]
      ENC[Encrypted-traffic CNN-LSTM<br/>TLS 1.3 / QUIC metadata]
    end
    AI --> UEBA[UEBA risk scoring<br/>ngfw/zerotrust/ueba.py]
    UEBA --> RL[DQN response policy<br/>ngfw/rl/agent.py]
    RL -- BLOCK --> SOAR[SOAR playbooks<br/>ngfw/soar/playbooks.py]
    RL -- RATE_LIMIT --> FW
    SOAR --> FW[Firewall rule table / nftables<br/>ngfw/firewall/enforcer.py]
    SOAR --> PDP[Zero Trust PDP<br/>revoke sessions & JIT]
    AI --> XAI[XAI occlusion attribution<br/>ngfw/xai/explain.py]
    XAI --> AUD[Hash-chained audit log<br/>ngfw/audit.py]
    XAI --> SIEM[Splunk / ELK / Sentinel / webhook]
    AUD --> API[FastAPI + WebSocket<br/>ngfw/api/server.py]
    API --> UI[SOC dashboard / attack view / admin console]
    FW --> HOSTS[Host inventory + allowlist<br/>ngfw/firewall/hosts.py]
    HOSTS --> API
    A3 --> PDP
```

Order matters: the cheap, evasion-proof, high-certainty layers run **first** (trust → rules →
deterministic protections), and only what survives reaches the ML engine. That keeps coverage
independent of model confidence and keeps the hot path fast.

---

## 3. The layers, in order

### 3.0 Admin allowlist (trust) — `ngfw/firewall/hosts.py`
Before anything else, a source on the admin **allowlist** is forced to `ALLOW` and skips all
inspection and enforcement. Trust is authoritative and shared (stored in the state store), so it
holds across every worker/gateway and survives a restart. This is how an operator says "this host
is known-good, never touch it."

### 3.1 Rule fast-path — `ngfw/firewall/enforcer.py`
A dynamic rule table checked before the AI engine. Rules carry a **TTL** (AI-generated blocks
expire automatically; admin blocks are persistent). The most-severe matching rule wins
(`ISOLATE > BLOCK > RATE_LIMIT > MONITOR > ALLOW`). Backends: `dryrun` (in-memory, safe for
demos/CI) or `nftables` (renders real `nft` commands into the `inet cognisecure` table and, with
`NGFW_EXECUTE=1` + root on Linux, applies them). Deletion looks the kernel handle up by comment so
expiry actually unprograms the rule.

### 3.2 Deterministic protection engine — `ngfw/firewall/protections.py`
A stateful fast-path that stops well-known attacks on **behaviour over time**, independent of any
model:

| Detector | Trips on | Action |
|---|---|---|
| `portscan` | one source hitting many distinct ports/hosts with tiny no-data probes | BLOCK |
| `syn_flood` | many half-open (SYN, no reply) connections from one source | BLOCK |
| `brute_force` | repeated connections from one source to an authentication port | BLOCK |
| `conn_flood` | a flat flood of connections from one source | RATE_LIMIT |
| `udp_flood` | a flood of UDP flows from one source | RATE_LIMIT |

Thresholds are env-tunable (`NGFW_PROT_*`), per-source state is **LRU-bounded** (a spoofed-source
flood can't exhaust memory), and because it counts *tuples and rates* rather than continuous
features it is **immune to feature-space (PGD) evasion** — the evasion-robust rate is 1.0.

### 3.3 Micro-segmentation — `ngfw/zerotrust/pdp.py`
Default-deny east-west matrix from `config/policy.yaml`. In `enforce` mode a disallowed path is
blocked outright; in `monitor` mode it is flagged.

### 3.4 AI detection engine — `ngfw/models/`
Five members, each reading a different view, combined by a learned **stacking meta-classifier**
fitted on a split the members never saw:

| Member | Input view | What it catches that the others miss |
|---|---|---|
| 1-D CNN | first 32 packets (size, IAT) + flow stats | local packet-train motifs (SYN floods, scan probes) |
| Bi-LSTM | same sequence | temporal ordering, request/response rhythm (brute force) |
| Transformer | packet tokens + a [FLOW] token | long-range dependencies across the whole flow |
| E-GraphSAGE | host graph of the recent window; flows are edges | fan-in (DDoS), fan-out (scans), shared C2 infrastructure |
| Autoencoder | flow stats, trained on benign only | deviation from normal → zero-day `ANOMALY` override |
| Meta-learner | log-probs of every member + AE score | learns which member to trust per class |

**11 classes:** `BENIGN`, `DOS`, `DDOS`, `PORTSCAN`, `BRUTEFORCE`, `WEB_ATTACK`, `BOTNET_C2`,
`EXFILTRATION`, `MALWARE_DELIVERY`, `DNS_TUNNEL`, `LATERAL_MOVEMENT`. A calibrated threshold
decides alert vs. allow; a benign flow far off the autoencoder's learned manifold becomes
`ANOMALY` (zero-day path). An **encrypted-traffic** CNN-LSTM reads TLS 1.3 / QUIC handshake +
timing metadata only (JA3 rarity, SNI entropy, cert fields, beacon score) and **never decrypts**.

If the engine raises, the pipeline **fails safe**: the deterministic layer still enforces and the
flow is surfaced as `UNINSPECTED/MONITOR`, never silently allowed (`summary().model_errors`).

### 3.5 UEBA — `ngfw/zerotrust/ueba.py`
Per-user/entity behavioural baselines; risk rises on off-hours activity, volume spikes, new
destinations, threat involvement. Feeds the policy and the Zero-Trust PDP.

### 3.6 Zero-Trust PDP — `ngfw/zerotrust/pdp.py`
Decision order: RBAC entitlement → JEA action scope → JIT grant → device posture →
micro-segmentation path → UEBA risk vs. sensitivity → `ALLOW` (TTL) / `STEP_UP` (MFA) / `DENY`.
Sessions are re-evaluated continuously and revoked when risk crosses the threshold or a playbook
revokes the identity. Also exposed at the application layer via an **Envoy ext_authz** endpoint.

### 3.7 Response policy (DRL) — `ngfw/rl/agent.py`
A Double-DQN observes a state vector (`STATE_DIM = len(ATTACK_CLASSES) + 7` — class probabilities,
threat score, anomaly score, user risk, asset criticality, encrypted flag, prior alerts from the
source, rate-limited flag) and chooses `ALLOW / MONITOR / RATE_LIMIT / BLOCK`. A `BLOCK` is
credited/penalised for every *future* flow of that source, so it learns the cost of
false-positive blocks on critical assets vs. the value of early containment. Trainable online in
simulation or **offline from real audit logs** (Conservative Q-Learning). A guard-rail never lets
it hard-block a flow the detector calls benign.

### 3.8 SOAR + enforcement — `ngfw/soar/playbooks.py`, `enforcer.py`
Playbooks orchestrate containment (block, isolate, revoke sessions, open a ticket, notify).
Verdicts become nftables rules. **Automation modes** (`NGFW_MODE` or `POST /api/v1/safety/mode`):
`shadow` (decide + log, never enforce) · `assisted` (auto-execute safe actions, queue destructive
ones for approval) · `autonomous` (auto within guardrails). Guardrails protect assets and cap
blast radius; destructive actions can need human approval; one-click rollback exists.

### 3.9 XAI + audit — `ngfw/xai/explain.py`, `ngfw/audit.py`
Every flagged flow gets an **occlusion-attribution** rationale (which features/graph drove the
verdict, in plain language). Decisions land in a **hash-chained, tamper-evident** audit log
(`GET /api/v1/audit/verify`) and are forwarded to the SIEM.

### 3.10 Host inventory + admin console — `ngfw/firewall/hosts.py`, `/admin`
Every host the firewall sees is tracked (segment, first/last seen, flow/byte counts, worst threat
+ attack labels, last action, LRU-bounded). The **admin console** (`/admin`) lists them with live
status and per-host actions: **Trust** (allowlist, never block, clears existing blocks), **Block**
(persistent nftables drop), **Isolate** (quarantine both directions), **Unblock**, **Forget**.
This is the "see every connected PC and mark it safe/harmful" operator capability.

---

## 4. Enforcement modes & data planes

- **Where it enforces** — `NGFW_FW_MODE`: `forward` (inline gateway protecting hosts behind it,
  nftables `forward` chain) or `host` (protect the machine it runs on, `input`/`output` chains).
- **Data plane** — `NGFW_DATAPLANE`: the default batched `tcpdump` tap, `nfqueue` for a true
  **inline per-packet** path (kernel asks for a verdict per unclassified packet), or the **XDP**
  line-rate drop fast-path scaffold (`ngfw/dataplane/xdp/`, `lab/XDP_DATAPLANE.md`).
- **Deployment topologies** (full runbooks in [USAGE.md](USAGE.md)): one-machine demo; 3-system
  gateway (attacker → firewall → victim); 2-system host firewall; and **wireless** (firewall as a
  hostapd Wi-Fi access point, `lab/WIFI_AP_DEPLOY.md`).

---

## 5. Production platform

```
collectors ─► Redis Stream bus ─► [stateless worker × N] ─┐
 (Zeek/Suricata/pcap/API)          each: ONNX ensemble     ├─► shared Redis state
                                   + pipeline + safety     │    (rules, sessions, UEBA,
 Envoy (ext_authz) ─► API/PDP ◄────────────────────────────┘     grants, approvals, trust)
       │                                                   │
 Caddy (TLS) ─► API                                        └─► Prometheus /metrics ─► Grafana
                                                                 JSON logs ─► SIEM
```

- **State & scale-out** — `ngfw/state/store.py` (Memory/Redis) + `bus.py` (Redis Streams, Kafka
  seam). Flows partition by source IP so a source's flows land on one worker (consistent graph +
  counters). Rules/sessions/trust carry native TTLs. Stateless workers scale horizontally; **load
  shedding** (`NGFW_MAX_INFLIGHT`) returns 503 under overload instead of falling over.
- **Serving** — `ngfw/serving/onnx_export.py` exports CNN/LSTM/Transformer/AE to ONNX (verified
  within 1e-6 of PyTorch); workers run `OnnxDetectionEngine`.
- **Security** — JWT/OIDC + API keys + RBAC (`viewer < analyst < admin`) on every mutating
  endpoint; per-client rate limiting; locked-down CORS; **auth on by default** (`NGFW_ENV=prod`
  refuses to boot with auth off or a placeholder secret); **TLS** via Caddy (`--profile tls`) or
  `scripts/gen_certs.sh`; least-privilege containers (`cap_drop: ALL`, read-only rootfs).
- **Observability** — Prometheus `/metrics`, Grafana dashboards, structured JSON logs, and
  Prometheus **alert rules** (`deploy/prometheus-alerts.yml`).
- **MLOps** — PSI drift detection, model registry, shadow-mode promotion; a **publishable,
  versioned dataset** (`scripts/export_dataset.py`, `docs/DATASET_DATASHEET.md`) + benchmark
  harness.
- **Release** — signed multi-arch images + SBOM + Trivy gate on tags (`.github/workflows/release.yml`).
- **Federated learning** — `ngfw/federated/` runs FedAvg with X25519 ECDH secure aggregation and
  poisoning resistance, over real mTLS in the networked demo.
- **Compliance** — DPDP pseudonymisation + CERT-In retention clock (`ngfw/compliance/`).

See [PRODUCTION_READINESS.md](PRODUCTION_READINESS.md) for what is production-ready, what is
partial, and what genuinely needs scale to finish.
