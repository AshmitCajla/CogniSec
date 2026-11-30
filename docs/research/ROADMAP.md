> **Historical research document (project version 1.1).** It records the academic work and has not
> been updated. Some claims, commands and file names no longer apply, including "evasion-robust",
> "production-ready", worker throughput projections and the old dashboards. Public-dataset figures
> were not re-measured for 1.2.0. See [PRODUCTION_ACCEPTANCE_REPORT](../PRODUCTION_ACCEPTANCE_REPORT.md)
> for what has been verified.

# CogniSecure — Roadmap, Engineering Journey & Interview Guide

What we built, in what order, and *why* — written so you can explain the whole project in an
interview or viva with confidence and honesty. Pair it with [ARCHITECTURE.md](ARCHITECTURE.md)
(how it works), [PRODUCTION_READINESS.md](PRODUCTION_READINESS.md) (what's left), and
[DEMO_GUIDE.md](DEMO_GUIDE.md) (pitch + video + Q&A bank).

---

## 1. The story in one minute

> We started from a research proposal for an AI next-gen firewall and built it end to end. First
> the **detection brain** — a five-model deep-learning ensemble that classifies traffic by
> behaviour, plus Zero Trust, UEBA and an RL response policy. Then we made it a **real firewall**:
> verdicts become kernel nftables rules, with a deterministic protection layer underneath the AI
> so coverage never depends on model confidence and can't be evaded. Then we made it a
> **product**: scale-out workers, auth/TLS, load shedding, signed releases, a publishable dataset,
> an admin console to manage connected hosts, and real multi-machine / wireless deployment. We're
> honest about the ceiling: real-traffic calibration, a certified line-rate data plane, and proven
> HA are the parts that genuinely need scale to finish.

---

## 2. How we built it — phase by phase

Each phase maps to the proposal and to real commits in the repo.

| Phase | What we did | Why it mattered | Key modules |
|---|---|---|---|
| **1. Data foundation** | Packet-level synthetic generator (11 classes, aligned tabular + sequence + TLS views) and real-dataset loaders (CIC-IDS2017/2018, UNSW-NB15) | One consistent source so every model can train end-to-end; real datasets for external validity | `ngfw/data/` |
| **2. Detection brain** | Five-model ensemble (CNN, LSTM, Transformer, E-GraphSAGE GNN, Autoencoder) + stacking meta-classifier; encrypted-traffic classifier | Each view catches what the others miss; the AE gives a zero-day path; encrypted analysis without decryption | `ngfw/models/` |
| **3. Zero Trust & response** | PDP (RBAC/JEA/JIT/posture/segmentation), UEBA, Double-DQN response policy, SOAR playbooks | Turns a classifier into a *policy* that decides and contains, weighing false-positive cost | `ngfw/zerotrust/`, `ngfw/rl/`, `ngfw/soar/` |
| **4. Explainability & trust** | Occlusion-attribution XAI per alert; hash-chained tamper-evident audit; SIEM forwarding | A firewall you can't explain or audit won't be trusted or deployed | `ngfw/xai/`, `ngfw/audit.py` |
| **5. From detector to firewall** | Real nftables enforcement (`forward`/`host` modes), NFQUEUE inline path, the privilege/handle fixes that made capture + enforcement actually work | It now *drops attackers on the wire*, not just alerts | `ngfw/firewall/enforcer.py`, `ngfw/dataplane/` |
| **6. Bulletproofing** | Deterministic protection engine (scans/floods/brute-force), fail-safe pipeline, input hardening, adversarial/evasion eval | A deterministic, evasion-proof floor under the AI; the system degrades safely, never fails open | `ngfw/firewall/protections.py`, `scripts/adversarial.py`, `layered_robustness.py` |
| **7. Scale & platform** | Redis shared state + stream bus, stateless ONNX workers, Helm/k8s, Prometheus/Grafana, federated learning | One process → a service many nodes can run | `ngfw/state/`, `ngfw/serving/`, `deploy/` |
| **8. Production hardening** | Auth-on-by-default + TLS, load shedding, least-privilege containers, signed-release pipeline + SBOM, alert rules | The difference between "works on my laptop" and "safe to deploy" | `ngfw/security/`, `ngfw/api/loadshed.py`, `.github/workflows/release.yml`, `deploy/` |
| **9. Research artifact** | Publishable, versioned, reproducible dataset + datasheet + benchmark harness | A citable contribution; reframes the project as *dataset + firewall* | `scripts/export_dataset.py`, `docs/DATASET_DATASHEET.md` |
| **10. Real-firewall admin** | Connected-hosts inventory + trust/block/isolate/forget console (`/admin`) | An operator can see every PC and mark it safe/harmful — what a real firewall admin does | `ngfw/firewall/hosts.py`, `dashboard/admin-console.html` |
| **11. Live & wireless demo** | 3-container demo + metrics/report, 3-PC hardware runbook, hostapd Wi-Fi AP deployment | Proof it works on real machines, wired and wireless | `scripts/demo.py`, `lab/` |

---

## 3. The hard problems we solved (good interview material)

- **"Detection that can't be evaded."** Pure ML can be fooled by perturbing features (PGD). We put
  a deterministic layer *underneath* that counts behaviour over time — so the evasion-robust rate
  is **1.0** while the ML alone is partly evadable. The two layers are complementary.
- **"Fail safe, not fail open."** If the model errors, the firewall still enforces deterministically
  and surfaces the flow as `UNINSPECTED/MONITOR` — it never silently allows traffic.
- **"It actually enforces."** We found and fixed the bugs that made enforcement a no-op: the pipeline
  created the enforcer without `execute=True`; rule removal emitted a placeholder handle so expiry
  did nothing; `tcpdump` dropped privileges and the capture hook got EACCES → zero flows. Real
  nftables rules now appear and expire correctly, verified on a live 3-machine attack.
- **"False positives are the real enemy."** The DRL policy weighs the cost of blocking good traffic
  on critical assets; under simulated drift it avoids the 224 false-positive blocks a default
  threshold produces. We still call out real-traffic calibration as the #1 production gap.
- **"Reproducible science."** We made the dataset byte-reproducible across machines (fixed a
  hash-seed-dependent entropy calc) so a released benchmark is exactly repeatable.

---

## 4. Current status & what's left

**Done and verified:** the detection brain, Zero Trust, XAI, audit, real nftables enforcement
(live 3-machine demo: attacker blocked in ~6s), the deterministic + evasion-proof floor, the admin
host console, scale-out scaffolding, auth/TLS/load-shed/least-privilege, signed releases + SBOM,
alert rules, the publishable dataset, and wired + wireless deployments. **67 tests pass**, plus an
8/8 brutal stress battery and a 1.0 evasion-robustness result.

**Genuinely left for production (needs scale / real environment — accepted, not hidden):**
1. **Real-traffic calibration** — tune on the target network's own baseline to kill false
   positives. Inherently needs that network's data.
2. **Certified line-rate data plane** — the XDP drop path is scaffolded; finishing it (IPv6/5-tuple,
   in-kernel TTL, libbpf/CO-RE, native-driver attach) and **soak-testing at multi-Gbps** is a
   project on its own.
3. **Proven HA/failover** — redundant gateways, Redis HA, a chaos/failover run.

The framing for the viva: *the hard research and most of the hardening are done; what remains is
performance certification, calibration on real data, and HA — engineer-months on real
infrastructure, not a redesign.*

---

## 5. Who built what

| Member | Role | Primary modules |
|---|---|---|
| Ashmit Cajla | AI architecture & system design | `ngfw/models`, `ngfw/rl`, `ngfw/federated`, `ngfw/xai` |
| Aakash Chandra | Backend & deployment | `ngfw/api`, `ngfw/firewall`, `ngfw/soar`, `deploy/`, Docker |
| Aastha Garg | Data engineering | `ngfw/data`, `ngfw/capture`, dataset loaders & benchmarks |
| Ananya | Frontend / dashboard | `dashboard/` |
| Ragini | Testing & documentation | `tests/`, `docs/`, evaluation scripts & report tables |

---

## 6. Prove every claim (commands)

| Claim | Command | Expected |
|---|---|---|
| Everything works | `make verify` | subsystem readiness check passes |
| Unit + integration tests | `make test` | 67 passed, 1 skipped |
| Live firewall blocks a real attack | `make demo` | attacker dropped in ~6s, nft rule appears |
| Brutal stress/robustness | `make brutal` (against a running API) | 8/8, model FP 0.000 |
| Evasion-proof floor | `python -m scripts.layered_robustness` | deterministic + evasion-robust = 1.0 |
| Real-dataset accuracy | `make benchmark` (needs `data/`) | see [RESULTS.md](RESULTS.md) |
| Publishable dataset + benchmark | `make dataset && make dataset-bench DS=dataset/cognisecure-synth-v1.0` | acc ~0.995, FPR ~0.001 |
| Throughput | `make loadtest` | ~2.5–3.6k flows/s per worker |
| Admin host management | open `/admin`, Trust/Block a host | status + nft rule change live |

For the pitch, live-demo runbook, 3-minute video script and the full interview Q&A bank, see
[DEMO_GUIDE.md](DEMO_GUIDE.md).
