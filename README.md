# CogniSecure — AI-Driven Next-Gen Firewall for Dynamic Threat Detection and Zero Trust

Capstone project CPG 188 · Thapar Institute of Engineering & Technology
Team: Ashmit Cajla, Aakash Chandra, Aastha Garg, Ananya, Ragini · Mentor: Dr. Sachin Kansal

CogniSecure is an AI-driven NGFW that covers the whole path from raw traffic to an explained,
audited enforcement decision — and runs as a real, scalable, secured service, not just a demo.
It **classifies traffic by behaviour** with a five-model deep-learning ensemble, **enforces Zero
Trust**, and — unlike a pure detector — **drops attackers with real kernel nftables rules**, with
a deterministic layer underneath the AI that is provably evasion-robust. Every block carries an
explainable-AI rationale and a tamper-evident audit record, and an **admin console** lets an
operator see every connected host and mark it safe or harmful.

```
trust check ─► rule fast-path ─► deterministic protections ─► micro-segmentation ─► AI ensemble
   ─► UEBA risk ─► DQN policy ─► SOAR playbook ─► nftables ─► XAI rationale ─► audit + SIEM + dashboards
```

**New to the repo? Read the docs in this order:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (how
it works) → [docs/ROADMAP.md](docs/ROADMAP.md) (what we built & why, + interview guide) →
[docs/USAGE.md](docs/USAGE.md) (every way to run it). Full map: [docs/README.md](docs/README.md).

---

## 1. Quick start (macOS / Linux)

```bash
# Python 3.11+ and Node 18+ recommended
python3 -m venv .venv && source .venv/bin/activate
make install          # CPU PyTorch + requirements
make verify           # subsystem readiness check (confirms it works)
make run              # http://localhost:8000   (API docs: /docs)
```

A trained model is bundled in `artifacts/model/`, so `make run` works immediately. The built-in
simulator produces live traffic and launches an attack campaign periodically; trigger one yourself
from the dashboard's **Launch attack** menu.

**Three dashboards** (all same-origin on the API):
- `/` — the full **SOC dashboard** (detections, network graph, SOAR, Zero Trust, UEBA)
- `/attack` — a focused **attack view** for demos/video (SECURE → UNDER ATTACK → BLOCKED, with XAI)
- `/admin` — the **admin console**: every connected host + Trust / Block / Isolate / Forget

Retrain or run experiments: `make train` · `make rl` · `make federated` · `make zeroday` ·
`make adversarial`. Docker: `docker compose up --build`. Live multi-container attack demo:
`make demo`. Full deployment options (3-system gateway, host firewall, wireless hostapd AP) in
[docs/USAGE.md](docs/USAGE.md).

## 2. Architecture

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full data-flow diagram and every
component. The layers run cheapest-and-most-certain first (trust → rules → deterministic
protections), so only what survives reaches the ML engine.

![SOC dashboard](docs/dashboard.png)

| Proposal phase | Where it lives |
|---|---|
| 1. Data acquisition & setup | `ngfw/data/synthetic.py` (packet-level generator, 11 classes), `ngfw/data/loaders.py` (CIC-IDS2017/2018, UNSW-NB15), `ngfw/capture/pcap_flows.py` |
| 2. Preprocessing & features | `ngfw/data/preprocess.py` (log-scaling, standardisation, SMOTE + Tomek), `ngfw/data/schema.py` |
| 3. AI model development | `ngfw/models/` (CNN, LSTM, Transformer, E-GraphSAGE, Autoencoder, stacking) |
| 4. Encrypted traffic analysis | `EncryptedNet` in `nets.py`; JA3 rarity, SNI entropy, cert features, beacon score |
| 5. Zero Trust policy engine | `ngfw/zerotrust/pdp.py`, `ueba.py`, `config/policy.yaml` |
| 6. SOAR & RL policy | `ngfw/soar/playbooks.py`, `ngfw/rl/agent.py` (Double-DQN), `ngfw/firewall/enforcer.py` |
| 7. SOC dashboard & admin | `dashboard/`, `ngfw/api/server.py`, `ngfw/firewall/hosts.py` (host inventory) |
| 8. Testing & deployment | `tests/`, `scripts/adversarial.py`, `scripts/brutal_test.py`, `Dockerfile`, `deploy/` |
| Firewall & data plane | `ngfw/firewall/` (enforcer, protections, pipeline, hosts), `ngfw/dataplane/` (NFQUEUE, XDP) |
| XAI + audit | `ngfw/xai/explain.py`, `ngfw/audit.py` |
| Scale-out, serving, security | `ngfw/state/`, `ngfw/serving/`, `ngfw/security/` (auth, rate limit, load shed) |
| MLOps, integrations, compliance | `ngfw/mlops/`, `ngfw/integrations/`, `ngfw/compliance/` |
| Federated learning | `ngfw/federated/` (FedAvg, X25519 secure aggregation, mTLS) |
| Dataset release | `scripts/export_dataset.py`, `scripts/dataset_benchmark.py`, `docs/DATASET_DATASHEET.md` |

### Who built what

| Member | Role | Primary modules |
|---|---|---|
| Ashmit Cajla | AI architecture & system design | `ngfw/models`, `ngfw/rl`, `ngfw/federated`, `ngfw/xai` |
| Aakash Chandra | Backend & deployment | `ngfw/api`, `ngfw/firewall`, `ngfw/soar`, `deploy/`, Docker |
| Aastha Garg | Data engineering | `ngfw/data`, `ngfw/capture`, dataset loaders & benchmarks |
| Ananya | Frontend / dashboard | `dashboard/` |
| Ragini | Testing & documentation | `tests/`, `docs/`, evaluation scripts & report tables |

## 3. Results

Honest, reproducible numbers. Full analysis in [docs/RESULTS.md](docs/RESULTS.md); the engineering
journey behind them in [docs/ROADMAP.md](docs/ROADMAP.md).

### 3a. Real public datasets (the numbers that matter)

| Dataset / protocol | CogniSecure acc | FPR | Random Forest acc | Note |
|---|---|---|---|---|
| CIC-IDS2017 (within-dataset) | 97.5% | **0.9%** | 99.7% | competitive; lowest FPR |
| UNSW-NB15 (official split) | 75.0% | **0.55%** | 72.9% (FPR 26%) | beats RF, 47× lower FPR |
| **Cross 2017→2018 (unseen network)** | **34.6%** | — | 33.3% | both collapse — the key honest finding |

Cross-dataset collapse is expected and well-documented: flow-based NIDS do not transfer across
networks. It is exactly why the system ships drift detection, retraining, shadow-mode promotion and
federated learning. Report these **alongside** — never instead of — the synthetic figures.

### 3b. Synthetic enterprise traffic (full-pipeline, held-out test split)

From the frozen, reproducible **CogniSecure-Synth v1.0** release (`make dataset-bench`):

| Metric | Value | Proposal target |
|---|---|---|
| Accuracy | **99.52%** | ≥ 95% |
| Detection rate (any attack flagged) | **99.57%** | – |
| False-positive rate | **0.09%** | < 2% |
| Ensemble inference latency | ~0.4 ms / flow | sub-second |

11 classes (1 benign + 10 attack). Dataset is versioned, checksummed and byte-reproducible — see
[docs/DATASET_DATASHEET.md](docs/DATASET_DATASHEET.md).

### 3c. Response policy, robustness, federated (highlights)

- **DRL policy** (`artifacts/model/rl_report.json`): matches the best hand-tuned threshold with
  **0 false-positive blocks** under simulated drift, where a default threshold produces 224.
- **Evasion** (`scripts/adversarial.py` + `layered_robustness.py`): under PGD the stacked ensemble
  + autoencoder holds ~89% where a single model drops to 25%; the **deterministic layer is
  evasion-robust = 1.0**.
- **Federated** (`artifacts/federated_report.json`): robust aggregation recovers **99.0% detection
  with a poisoning node** (vs. 48.5% for naive FedAvg).
- **Brutal battery** (`make brutal`): 8/8, model FP 0.000 on policy-allowed benign.

## 4. Using real traffic

```bash
pip install scapy
python -m ngfw.capture.pcap_flows capture.pcap --post http://localhost:8000/api/v1/flows
# or POST flows from any exporter (Zeek / CICFlowMeter / NetFlow):
curl -X POST localhost:8000/api/v1/flows -H 'Content-Type: application/json' -d '[{
  "src_ip":"10.10.1.12","dst_ip":"45.9.1.2","dst_port":443,"user":"aarav.00",
  "features":{"fwd_pkts":14,"bwd_pkts":12,"is_encrypted":1,"tls13":1,"ja3_rarity":0.95,
              "cert_self_signed":1,"beacon_score":0.92},
  "packet_sizes":[220,-180,230,-170], "packet_iats_ms":[0,5000,4980,5010]}]'
```

**Enforce for real:** `NGFW_BACKEND=nftables` **and `NGFW_EXECUTE=1`** (root on a Linux gateway;
rules go into the `inet cognisecure` table). Choose `NGFW_FW_MODE=forward` (inline gateway) or
`host` (protect this machine), and `NGFW_DATAPLANE=nfqueue` for per-packet inline. Full runbooks,
including the **wireless hostapd AP** deployment, in [docs/USAGE.md](docs/USAGE.md).

## 5. Main API endpoints

| Method & path | Purpose |
|---|---|
| `POST /api/v1/flows` | score flows → decisions (label, confidence, XAI, action, playbook) |
| `GET /api/v1/summary`, `/timeline`, `/heatmap`, `/topology`, `WS /ws/events` | dashboard feeds |
| `GET/POST/DELETE /api/v1/rules` | dynamic firewall rules |
| `GET /api/v1/hosts`, `POST .../{ip}/trust\|block\|isolate\|unblock`, `DELETE .../{ip}` | **admin host management** |
| `POST /api/v1/access/evaluate`, `/access/jit`, `/access/jit/{id}/approve` | Zero Trust PDP |
| `GET /api/v1/risk`, `/soar/*`, `/audit/verify`, `/audit/{flow_id}` | UEBA · SOAR · tamper-evident audit |
| `GET /metrics` · `POST /api/v1/auth/token` · `POST /api/v1/simulator/{start,stop,attack}` | metrics · auth · demo traffic |

## 6. Production & deployment

Auth is **on by default** (`NGFW_ENV=prod` refuses to boot with auth off or a placeholder secret).
The scaled stack adds Redis shared state, stateless ONNX workers, Prometheus/Grafana, an Envoy
Zero-Trust PEP, load shedding, least-privilege containers, and optional Caddy TLS:

```bash
export JWT_SECRET=$(openssl rand -hex 32) BOOTSTRAP_ADMIN=admin:$(openssl rand -hex 12)
docker compose -f docker-compose.prod.yml --profile tls up --build --scale worker=3
# Kubernetes: helm install cognisecure deploy/helm/cognisecure   (workers autoscale 2→10)
```

What's production-ready vs. what genuinely needs scale (real-traffic calibration, a certified
line-rate eBPF/XDP data plane, proven HA) is laid out honestly in
[docs/PRODUCTION_READINESS.md](docs/PRODUCTION_READINESS.md). Tests: **67 passed, 1 skipped**
(`make test`).

## 7. Repo layout

```
ngfw/        core: data, models, xai, zerotrust, soar, rl, federated, firewall, dataplane,
             capture, api, state, serving, security, mlops, integrations, compliance
dashboard/   SOC dashboard (React+D3) + standalone attack-demo.html and admin-console.html
scripts/     train, train_rl, benchmark, loadtest, demo, brutal_test, export_dataset, federated_*, …
deploy/      helm chart, envoy, prometheus (+ alerts), grafana, k8s, Caddyfile
lab/         live-attack runbooks: LAB_GUIDE, HOST_FIREWALL, GATEWAY_DEPLOY, INLINE_DATAPLANE,
             WIFI_AP_DEPLOY, XDP_DATAPLANE, and wifi-ap/ (hostapd scripts)
docs/        ARCHITECTURE, ROADMAP, USAGE, PRODUCTION_READINESS, RESULTS, DATASET_DATASHEET,
             DEMO_GUIDE, REPORT  (index: docs/README.md)
tests/       67 unit + integration tests
artifacts/model/   the bundled trained model + ONNX exports
```
