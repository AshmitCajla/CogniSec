> **Historical research document (project version 1.1).** It records the academic work and has not
> been updated. Some claims, commands and file names no longer apply, including "evasion-robust",
> "production-ready", worker throughput projections and the old dashboards. Public-dataset figures
> were not re-measured for 1.2.0. See [PRODUCTION_ACCEPTANCE_REPORT](../PRODUCTION_ACCEPTANCE_REPORT.md)
> for what has been verified.

# CogniSecure NGFW — Project Report

**AI-Driven Next-Generation Firewall for Dynamic Threat Detection and Zero Trust Implementation**

Capstone project (CPG 188), Thapar Institute of Engineering and Technology. Built on SIH 2025
problem statement 25160. This report documents the system, how it was verified, the measured
results, the live attack demonstration, and an honest account of what is and isn't production-ready.

---

## 1. Executive summary

CogniSecure is a working next-generation firewall that replaces static signature matching with
behaviour-driven AI detection, enforces Zero Trust policy, and — critically — **acts as a real
firewall**: it inspects live traffic and drops attackers with kernel `nftables` rules, inline.

| Dimension | Result |
|---|---|
| Detection model | 11-class deep ensemble (CNN+LSTM+Transformer+GNN+Autoencoder) |
| Held-out accuracy / macro-F1 / FPR | **0.9961 / 0.9934 / 0.0006** (synthetic) |
| Real-dataset accuracy | CIC-IDS2017 **0.975** (FPR 0.009); UNSW-NB15 **0.75** |
| Deterministic protection layer | 5 detectors, **evasion-robust (1.0)** |
| Enforcement | real `nftables` — host, gateway (inline), and NFQUEUE per-packet modes |
| Automated tests | **54 passing** (1 skipped) |
| Live demo | attacker VM scanned/brute-forced a victim through the gateway; **blocked in ≈ seconds** |

The headline engineering contribution beyond the original prototype: a **deterministic protection
engine** and a **working enforcement data plane** (including an inline NFQUEUE path), which turn a
detector into an actual firewall and make detection robust to feature-space evasion.

---

## 2. Architecture

```
          ┌─────────────── Data plane (enforcement) ───────────────┐
 traffic ─┤ 1) existing rule fast-path   2) deterministic protections │─► verdict
          │ 3) AI ensemble   4) micro-segmentation + UEBA   5) DRL policy │
          └────────────────────────────────────────────────────────┘
                                   │ BLOCK / RATE_LIMIT / ISOLATE
                                   ▼
                       Enforcer → nftables (inet cognisecure)
```

Modules (in `ngfw/`): `data` (schema, synthetic generator, loaders, preprocess), `models`
(ensemble engine, nets, training), `firewall` (enforcer, **protections**, pipeline), `dataplane`
(**inline NFQUEUE**, flow tracker), `zerotrust` (PDP, UEBA), `soar` (playbooks, safety), `rl`
(DQN policy), `federated` (FedAvg, secure aggregation, mTLS), `xai`, `serving` (ONNX, worker),
`security` (auth, rate-limit), `state` (shared store + bus), `capture` (pcap→flows), `api`,
`integrations` (SIEM, threat-intel). ~6,800 lines of Python.

### 2.1 Detection ensemble
Five complementary members aggregated by a learned meta-classifier:
- **CNN** — spatial patterns in the packet-size/IAT sequence
- **LSTM** — temporal dependencies across the flow
- **Transformer** — contextual dependencies
- **GNN (E-GraphSAGE)** — host communication-graph structure (lateral movement, coordinated C2)
- **Autoencoder** — unsupervised anomaly score for zero-day / unknown patterns

Attack classes (11): BENIGN, DOS, DDOS, PORTSCAN, BRUTEFORCE, WEB_ATTACK, BOTNET_C2,
EXFILTRATION, MALWARE_DELIVERY, **DNS_TUNNEL**, **LATERAL_MOVEMENT**. Encrypted traffic
(TLS 1.3 / QUIC) is classified from handshake metadata and flow behaviour — **no payload
decryption**.

### 2.2 Deterministic protection engine (`ngfw/firewall/protections.py`)
A stateful fast-path that runs **before** the ML engine and stops well-known attacks on
behaviour alone — independent of model confidence and immune to feature-space evasion:

| Detector | Trips on | Action |
|---|---|---|
| portscan | one source → many distinct ports/hosts, tiny probes | BLOCK |
| syn_flood | many half-open connections from one source | BLOCK |
| brute_force | repeated connections to an auth port | BLOCK |
| conn_flood | volumetric connection flood | RATE_LIMIT |
| udp_flood | UDP flood from one source | RATE_LIMIT |

Per-source state is LRU-bounded so a spoofed-source flood cannot exhaust memory.

### 2.3 Zero Trust, SOAR, DRL
NIST SP 800-207-aligned Policy Decision Point with micro-segmentation (default-deny matrix),
continuous UEBA risk scoring, and JIT/JEA grants. SOAR runs ≥5 response playbooks on
high-confidence detections; a Deep-Q policy chooses ALLOW/MONITOR/RATE_LIMIT/BLOCK to balance
security against false-positive cost. Every decision is written to a tamper-evident hash-chained
audit log with an XAI rationale.

### 2.4 Enforcement data plane
`Enforcer` renders verdicts to the `inet cognisecure` nftables table. Three deployment shapes:
- **host** (`input` chain) — protect the machine it runs on
- **gateway** (`forward` chain) — inline, protect hosts behind it
- **inline NFQUEUE** (`ngfw/dataplane/`) — per-packet verdicts; the kernel queues unclassified
  packets for an immediate decision and enforces installed rules at line rate, with `bypass`
  fail-open safety.

---

## 3. How it was verified

### 3.1 Automated test suite — **54 passing** (1 skipped)
`pytest` covers: detection engine round-trip + accuracy, the full pipeline (attack containment,
rule fast-path, audit integrity), Zero Trust PDP, UEBA, SOAR playbooks, safety guardrails, the
deterministic protection engine (every detector + benign + window expiry + memory bound), the
inline data plane (flow tracking + per-packet decisions + fail-safe), input hardening, federated
secure aggregation + poisoning resistance, and the demo metrics/report generator.

### 3.2 Subsystem readiness check
`make verify` (`scripts.smoke_test`) exercises 9 subsystems end-to-end: detection, pipeline+SOAR,
Zero Trust, audit hash chain, secure aggregation, safety guardrails, drift detection, shared
state. (ONNX serving requires the `onnx` package; the PyTorch path is the default and passes.)

### 3.3 Model evaluation
Trained on 22,000 synthetic flows (packet-level, so tabular and sequence views are consistent).
Held-out test (3,300 flows):

| Metric | Value |
|---|---|
| Accuracy | 0.9961 |
| Macro-F1 | 0.9934 |
| Detection rate | 0.9973 |
| False-positive rate | 0.0006 |
| Inference latency | 0.18 ms / flow |

Per-class recall is ≥0.976 for all 11 classes, including the two new ones (DNS_TUNNEL 0.990,
LATERAL_MOVEMENT 0.976). Member validation accuracies cluster ~0.995.

**Real datasets** (run with `make benchmark` when `data/` is present):

| Dataset | Accuracy | FPR | Note |
|---|---|---|---|
| CIC-IDS2017 | 0.975 | 0.009 | meets the proposal's ≥95% / <2% targets |
| UNSW-NB15 | 0.75 | 0.006 | weaker — different feature semantics; several classes hard |
| CIC-IDS2017 → 2018 (cross) | 0.35 | — | on par with RF/LR baselines; cross-dataset generalisation is a known hard problem |

These real-world numbers are reported honestly: strong on CIC-IDS2017, mediocre cross-dataset.

### 3.4 Adversarial / evasion robustness (Phase 8)
`scripts/adversarial.py` runs PGD evasion against the ML ensemble. `scripts/layered_robustness.py`
then shows the deterministic layer is unaffected: across port-scan, brute-force, and flood
campaigns, deterministic catch rate **1.0** and **evasion-robust rate 1.0** — perturbing the
continuous flow features (what fools the ML) does not change the deterministic decision at all.
The two layers are complementary: ML generalises to novel/encrypted threats; the deterministic
layer is an evasion-proof floor for behavioural attacks.

---

## 4. Live attack demonstration

A fully automated, reproducible demo (`make demo` → `scripts/demo.py`) stands up three containers —
**attacker** (Kali, `nmap`+`hydra`), **gateway** (CogniSecure NGFW, inline), **victim**
(Ubuntu, SSH+HTTP) — on two isolated segments. The attacker reaches the victim *through* the
gateway. The demo runs a real attack campaign, polls the gateway API throughout, verifies the
attacker is cut off, and writes `artifacts/demo/REPORT.md` + `metrics.json` + a `timeseries.jsonl`.

**Verified live run (3 containers on Docker, all checks green):**

| Check | Result |
|---|---|
| Baseline: victim reachable before attack | ✅ |
| Attack detected (attacker flows flagged) | ✅ |
| Attacker blocked by a firewall rule | ✅ |
| Real `nft` drop rule present on the gateway | ✅ |
| Attacker cut off from victim after block | ✅ |

| Metric | Value |
|---|---|
| Time to block the attacker | **6.2 s** (during the port scan) |
| Enforcing rule | `BLOCK` on `10.10.2.10` — "port scan: 32 ports / 1 hosts in 10s" |
| Deterministic PORTSCAN trips | 23 |
| Flows inspected during the run | 3,349 |
| Detection latency p50 / p99 | 4.6 / 111 ms |

Full generated report: `artifacts/demo/REPORT.md` (+ `metrics.json`, `timeseries.jsonl`). Reproduce
with `make demo`.

**Topology**
```
attacker 10.10.2.10 ──► [ CogniSecure gateway: forward + inspect + drop ] ──► victim 10.20.0.10
```
The demo verifies, as pass/fail checks: baseline reachability before the attack, attack detection,
an installed firewall rule on the attacker, a real `nft` drop rule on the gateway, and the
attacker being cut off from the victim afterwards.

---

## 5. Deployment

| Goal | Command |
|---|---|
| Single-node demo + dashboard | `make run` → http://localhost:8000 |
| Live 3-container attack demo | `make demo` |
| Host firewall (protect this box) | `docker compose -f lab/docker-compose.host.yml up` |
| Inline gateway (protect hosts behind) | `docker compose -f lab/docker-compose.gateway.yml up` |
| Inline per-packet (NFQUEUE) | `docker compose -f lab/docker-compose.inline.yml up` |
| Scaled stack (Redis + workers + Prometheus/Grafana) | `docker compose -f docker-compose.prod.yml up --scale worker=3` |

Enforcement is gated by `NGFW_BACKEND=nftables` + `NGFW_EXECUTE=1` (root + `NET_ADMIN`), with
`NGFW_FW_MODE` (host/forward) and `NGFW_DATAPLANE` (tap/nfqueue) selecting the mode. Full
deployment and wiring notes: `lab/GATEWAY_DEPLOY.md`, `lab/HOST_FIREWALL.md`,
`lab/INLINE_DATAPLANE.md`, `lab/WIFI_AP_DEPLOY.md`, `docs/ARCHITECTURE.md`.

---

## 6. Honest limitations & future work

- **Training is synthetic-heavy.** The model is strong on CIC-IDS2017 but weaker on UNSW and
  cross-dataset — normal for this problem, and reported transparently. Real deployment needs
  training/tuning on the target network's own traffic.
- **Encrypted-traffic and federated results are demonstrated at prototype scale**, not proven
  across real organisations.
- **Data-plane throughput.** The batch pcap tap adds seconds of latency; the NFQUEUE inline path
  gives per-packet verdicts but userspace NFQUEUE caps at hundreds of Mbps. True multi-Gbps
  line-rate inspection requires eBPF/XDP or DPDK — the stated future work.
- **False positives on unfamiliar real traffic.** A synthetic-trained model flags some benign
  real-world flows; production use needs calibration on real baselines (the deterministic layer
  and segmentation are not affected by this).

Recommended next steps, highest-impact first: (1) eBPF/XDP or DPDK line-rate data plane;
(2) calibration + benchmarking on real target-network traffic; (3) packaging (TLS + auth on by
default, signed releases) and HA scale-out (already supported via the shared Redis state).

---

## 7. Reproducing everything

```bash
make install            # deps
make verify             # 9-subsystem readiness check
make test               # 54 automated tests (1 skipped)
make demo               # live 3-container attack demo + metrics + report  (needs Docker)
python -m scripts.layered_robustness --model artifacts/model   # evasion-robustness report
make benchmark          # real-dataset evaluation (needs data/)
```
