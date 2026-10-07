# CogniSecure — AI-Driven Next-Gen Firewall for Dynamic Threat Detection and Zero Trust

Capstone project CPG 188 · Thapar Institute of Engineering & Technology
Team: Ashmit Cajla, Aakash Chandra, Aastha Garg, Ananya, Ragini · Mentor: Dr. Sachin Kansal

CogniSecure is an AI-driven NGFW that covers the whole path from raw traffic to an explained,
audited enforcement decision — and is built to run as a real, scalable, secured service, not
only a demo.

**Detection & Zero Trust**
* a **hybrid deep-learning ensemble** (1-D CNN, Bi-LSTM, Transformer, E-GraphSAGE GNN and an
  Autoencoder) combined by a stacking meta-learner;
* **encrypted-traffic analysis** for TLS 1.3 and QUIC that reads handshake and timing metadata
  only and never decrypts;
* a **Zero Trust Policy Decision Point** (NIST SP 800-207) — RBAC, JEA, JIT, device posture,
  micro-segmentation, continuous UEBA risk — enforced both in the network and, via an **Envoy
  ext_authz endpoint**, at the application layer;
* a **Deep RL (DQN) response policy** (ALLOW / MONITOR / RATE_LIMIT / BLOCK), trainable online
  in simulation *or* **offline from real audit logs** (Conservative Q-Learning);
* **six SOAR playbooks**, **explainable AI** per alert, and a **hash-chained audit trail**.

**Production platform** (this is what makes it deployable — see `docs/PRODUCTION.md`)
* **Real-dataset evaluation** on CIC-IDS2017, UNSW-NB15 and cross-dataset 2017→2018, with
  Random-Forest/LogReg baselines (`docs/RESULTS.md`);
* **Scale-out**: shared state + stream bus (Redis, Kafka-shaped seam), **stateless ONNX
  inference workers**, a load-test harness (~3.6k flows/s per worker, ~36k across 10);
* **Security**: JWT/OIDC auth, API keys, **RBAC** on every mutating endpoint, per-client rate
  limiting, locked-down CORS, TLS;
* **Safe automation**: **shadow / assisted / autonomous** modes, **human-in-the-loop approvals**
  for destructive actions, **guardrails** (protected assets, blast-radius caps) and **one-click
  rollback**; drift detection (PSI), a model registry and shadow-mode promotion;
* **Federated learning over real mutual-TLS HTTPS** with **X25519 ECDH secure aggregation** and
  poisoning resistance;
* **Integrations**: STIX/TAXII + MISP threat intel, ticketing (Jira/ServiceNow/TheHive), Slack
  approvals, MDM/EDR posture webhook, Splunk/ELK/Sentinel forwarders;
* **Ops & compliance**: Prometheus metrics + Grafana, JSON logs, Helm chart + HPA, CI with image
  scanning, and DPDP/CERT-In retention & incident-reporting controls;
* a **React + D3 SOC dashboard** over a FastAPI REST + WebSocket API.

---

## 1. Quick start (macOS / Linux)

```bash
# Python 3.10+ and Node 18+ required
python3 -m venv .venv && source .venv/bin/activate
make install          # CPU PyTorch + requirements
make verify           # 9/9 subsystem readiness check (confirms it works)
make ui               # build the dashboard (once)
make run              # http://localhost:8000  (API docs: /docs)
```

A trained model is already included in `artifacts/model/`, so `make run` works right away.
The built-in simulator produces live traffic and launches a new attack campaign every
20 s. You can also start a campaign yourself from the dashboard's **Launch attack** menu.

To retrain everything from scratch:

```bash
make train            # detection ensemble, ~6-7 min on a laptop CPU
make rl               # DQN response policy, ~4 min
make federated        # federated-learning experiment, ~1 min
make zeroday          # hold-out-class (zero-day) experiment, ~3 min
make adversarial      # PGD evasion test against the trained model, ~1 min
make test             # 15 unit + integration tests
```

Using Docker instead: `docker compose up --build` (the model is trained during the image build).

## 2. Architecture

```
flows ─► rule fast-path ─► micro-segmentation ─► AI ensemble ─► UEBA risk ─► DQN policy
      ─► SOAR playbook ─► firewall rules / nftables ─► XAI rationale ─► audit log + SIEM + dashboard
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full data-flow diagram and design notes.

![SOC dashboard](docs/dashboard.png)

| Proposal phase | Where it lives |
|---|---|
| 1. Data acquisition & setup | `ngfw/data/synthetic.py` (packet-level generator), `ngfw/data/loaders.py` (CIC-IDS2017/2018, UNSW-NB15), `ngfw/capture/pcap_flows.py` (pcap → flows, TLS ClientHello parser) |
| 2. Preprocessing & feature engineering | `ngfw/data/preprocess.py` (log-scaling, standardisation, **SMOTE + Tomek links**), `ngfw/data/schema.py` |
| 3. AI model development | `ngfw/models/nets.py`, `training.py`, `engine.py` (CNN, LSTM, Transformer, **E-GraphSAGE**, Autoencoder, stacking) |
| 4. Encrypted traffic analysis | `EncryptedNet` (CNN-LSTM) in `nets.py`; JA3 rarity, SNI entropy, cert features, beacon score |
| 5. Zero Trust policy engine | `ngfw/zerotrust/pdp.py`, `ueba.py`, `config/policy.yaml` |
| 6. SOAR & RL policy optimisation | `ngfw/soar/playbooks.py`, `ngfw/rl/agent.py` (Double-DQN), `ngfw/firewall/enforcer.py` |
| 7. SOC dashboard | `dashboard/` (React + D3), `ngfw/api/server.py`, `ngfw/integrations/siem.py` (Splunk, ELK, Sentinel, webhook) |
| 8. Testing & deployment | `tests/`, `scripts/adversarial.py`, `scripts/zero_day.py`, `Dockerfile`, `docker-compose.yml`, `deploy/k8s/cognisecure.yaml` |
| XAI + audit | `ngfw/xai/explain.py`, `ngfw/audit.py` |
| Federated learning | `ngfw/federated/fedavg.py`, `scripts/federated_demo.py` |

| Scale-out state & bus | `ngfw/state/store.py` (Memory/Redis), `ngfw/state/bus.py` (Redis Streams / Kafka seam) |
| ONNX serving & workers | `ngfw/serving/onnx_export.py`, `onnx_engine.py`, `worker.py`; `scripts/loadtest.py` |
| Security (authN/Z, rate limit) | `ngfw/security/auth.py` (JWT/OIDC/API keys/RBAC), `ratelimit.py` |
| Safe automation | `ngfw/soar/safety.py` (modes, guardrails, approvals, rollback); `ngfw/rl/offline.py` (offline RL) |
| MLOps | `ngfw/mlops/drift.py` (PSI drift, registry, shadow), `metrics.py` (Prometheus + JSON logs) |
| Integrations | `ngfw/integrations/threatintel.py` (STIX/TAXII, MISP), `ext_authz.py` (Envoy PEP), `connectors.py` |
| Networked FL | `ngfw/federated/secure_agg.py` (ECDH), `fl_server.py`, `fl_client.py`, `certs.py`; `scripts/federated_network.py` |
| Compliance | `ngfw/compliance/retention.py` (DPDP pseudonymisation, CERT-In clock, retention) |
| Real-data benchmarks | `ngfw/data/loaders.py`, `scripts/benchmark.py` |
| Deployment | `docker-compose.prod.yml`, `deploy/helm/`, `deploy/envoy-ext-authz.yaml`, `deploy/prometheus.yml`, `.github/workflows/ci.yml` |

### Suggested ownership (from the proposal's individual roles)

| Member | Role | Primary modules |
|---|---|---|
| Ashmit Cajla | AI architecture & system design | `ngfw/models`, `ngfw/rl`, `ngfw/federated`, `ngfw/xai` |
| Aakash Chandra | Backend & deployment | `ngfw/api`, `ngfw/firewall`, `ngfw/soar`, `deploy/`, Docker |
| Aastha Garg | Data engineering | `ngfw/data`, `ngfw/capture`, dataset loaders & benchmarks |
| Ananya | Frontend / dashboard | `dashboard/` |
| Ragini | Testing & documentation | `tests/`, `docs/`, evaluation scripts & report tables |

## 3. Results

### 3a. Real public datasets (the numbers that matter)

Full analysis in [`docs/RESULTS.md`](docs/RESULTS.md). Produced by `make benchmark` on the
actual CIC-IDS2017 / UNSW-NB15 / CIC-IDS2018 CSVs, with Random-Forest and Logistic-Regression
baselines on identical features.

| Dataset / protocol | CogniSecure acc | FPR | Random Forest acc | Note |
|---|---|---|---|---|
| CIC-IDS2017 (within-dataset) | 97.5% | **0.9%** | 99.7% | competitive; lowest FPR |
| UNSW-NB15 (official split) | 75.0% | **0.55%** | 72.9% (FPR 26%) | beats RF, 47× lower FPR |
| **Cross 2017→2018 (unseen network)** | **34.6%** | — | 33.3% | both collapse — the key honest finding |

The cross-dataset collapse is expected and well-documented: flow-based NIDS do not transfer
across networks. It is exactly why the system ships drift detection, retraining, shadow-mode
promotion and federated learning. Report these alongside — never instead of — the synthetic
figure below.

### 3b. Synthetic enterprise traffic (upper bound, full-pipeline)

Setup: 30,000 flows (62% benign, 8 attack classes), a 70/15/15 split, SMOTE-Tomek on the
training split only, and 10 epochs. All figures are on the held-out test split (4,500 flows),
using the same alert threshold the running system uses.

| Metric | Value | Proposal target |
|---|---|---|
| Accuracy | **99.60%** | ≥ 95% |
| Macro F1 | **99.36%** | – |
| Detection rate (any attack flagged) | **99.54%** | – |
| False-positive rate | **0.15%** | < 2% |
| Encrypted-traffic classifier accuracy (benign / C2 / exfil / malware) | **99.83%** | – |
| Ensemble inference latency (batch) | ~0.4 ms / flow | sub-second |
| SOAR playbook execution | ~0.5 ms per run | sub-second containment |

Per-member test accuracy: CNN 99.49%, LSTM 99.49%, Transformer 99.53%, GNN 99.67%, stacked ensemble 99.60%.

**Federated learning** (`artifacts/federated_report.json`): 3 organisations with non-IID data (Dirichlet α = 0.4), 15 rounds, plus one malicious participant.

| Setting | Accuracy | Detection rate | FPR |
|---|---|---|---|
| Centralised (upper bound) | 99.27% | 99.22% | 0.49% |
| Best single organisation alone | 92.07% | 85.19% | 0.22% |
| FedAvg + secure aggregation | 97.73% | 95.82% | 0.11% |
| FedAvg + differential privacy | 97.30% | 95.12% | 0.05% |
| FedAvg **with a poisoning node** | 79.97% | **48.52%** | 0.00% |
| Robust aggregation **with a poisoning node** | 98.93% | **99.04%** | 0.59% |

**DRL response policy** (`artifacts/model/rl_report.json`): 600 held-out per-source episodes.
25% of detector outputs are perturbed to simulate concept drift.

| Policy | Reward / episode | False-positive blocks | Attack flows allowed |
|---|---|---|---|
| DQN agent (no hand tuning) | 13.51 | 0 | 1 |
| Static threshold 0.5 (the usual default) | 0.11 | 225 | 1 |
| Static threshold 0.7 (best value from a grid search) | 13.56 | 0 | 2 |

The DQN matches the best hand-tuned threshold without being told which threshold to use.
Under drift it avoids the 224 false-positive blocks a default threshold produces, and it
rate-limits floods where a hard block is not needed.

**Zero-day experiment** (`scripts/zero_day.py`): EXFILTRATION is left out of training
entirely. The trained classifiers alone mostly call it benign. The autoencoder, trained on
benign traffic only and using a robust error with a per-feature cap, flags it as `ANOMALY`.
With the calibrated threshold (2.2 × benign p99), **83% of the unseen attack flows raise an
alert at a 0% benign false-positive rate**. At 1.5 × the catch rate is 100%, also at 0% FPR
in this run. Tune the threshold with `NGFW_ANOMALY_RATIO`.

**Adversarial evasion** (`scripts/adversarial.py`): a white-box PGD attack on the Transformer
member, restricted to features an attacker controls (packet sizes, timing, counts, rates)
and then transferred to the full system. ε is in standard-deviation units.

| ε | Surrogate still detects | Stacked ensemble | Ensemble + autoencoder |
|---|---|---|---|
| 0 | 100% | 100% | 100% |
| 0.25 | 95.7% | 99.7% | 99.7% |
| 0.5 | 65.6% | 89.0% | 91.5% |
| 1.0 | 24.9% | 49.9% | **89.4%** |

Model diversity plus the anomaly detector keeps detection high even when a single deep
model has been evaded.

> **Honesty note for the report.** These numbers come from the synthetic generator, so they
> show that the system works end to end. They are not a claim about real-world performance.
> For the benchmark table, train on CIC-IDS2017 or UNSW-NB15 with
> `python -m scripts.train --dataset cicids --path data/CIC-IDS2017/`. Those CSVs have no
> packet sequences or TLS fields, so the sequence members learn from tabular features only.
> The GNN, AE and tabular fusion still apply.

## 4. Using real traffic

```bash
pip install scapy
python -m ngfw.capture.pcap_flows capture.pcap --post http://localhost:8000/api/v1/flows
```

Or POST flows from any exporter (Zeek, CICFlowMeter, NetFlow collector):

```bash
curl -X POST localhost:8000/api/v1/flows -H 'Content-Type: application/json' -d '[{
  "src_ip":"10.10.1.12","dst_ip":"45.9.1.2","dst_port":443,"user":"aarav.00",
  "features":{"fwd_pkts":14,"bwd_pkts":12,"fwd_bytes":3100,"bwd_bytes":2400,"is_encrypted":1,
              "tls13":1,"ja3_rarity":0.95,"cert_self_signed":1,"beacon_score":0.92},
  "packet_sizes":[220,-180,230,-170], "packet_iats_ms":[0,5000,4980,5010]}]'
```

To enforce for real, set `NGFW_BACKEND=nftables` and run as root on a Linux gateway. Rules
go into the `inet cognisecure` table. Set `NGFW_SEGMENTATION=enforce` to drop east-west
traffic that the segment matrix in `config/policy.yaml` does not allow.

## 5. Main API endpoints

| Method & path | Purpose |
|---|---|
| `POST /api/v1/flows` | score flows → decisions (label, confidence, XAI, action, playbook) |
| `GET /api/v1/summary`, `/timeline`, `/heatmap`, `/topology`, `WS /ws/events` | dashboard feeds |
| `GET/POST/DELETE /api/v1/rules` | dynamic firewall rules |
| `POST /api/v1/access/evaluate`, `/access/jit`, `/access/jit/{id}/approve` | Zero Trust PDP |
| `GET /api/v1/risk` | UEBA entity risk |
| `GET /api/v1/soar/playbooks`, `/soar/runs`, `/soar/tickets` | SOAR |
| `GET /api/v1/audit/verify`, `/audit/{flow_id}` | tamper-evident audit trail |
| `POST /api/v1/simulator/{start,stop,attack}` | demo traffic |

## 6. Known limitations and future work

* The pipeline state (rules, sessions, UEBA) is in memory, so run one replica. Scaling out
  needs Redis or another shared store.
* The AI tier is Python/PyTorch at roughly 1–7 ms per flow including graph context. Line-rate
  enforcement needs XDP/eBPF or DPDK in the data plane, with the AI tier programming it
  asynchronously.
* Federated learning runs as a simulation in one process. The aggregation maths is real;
  the transport (mTLS between sites) is not implemented.
* The adversarial evaluation works in feature space (PGD). Problem-space attacks (crafting
  real packets) and adversarial training are the natural next steps.
