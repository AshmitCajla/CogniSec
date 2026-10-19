# CogniSecure — Capstone Demo, Interview & Video Guide

How to present CogniSecure: the elevator pitch, the live-demo runbook, a shot-by-shot video
script, and a bank of interview questions with strong, honest answers.

---

## 1. The 60-second pitch
> Traditional firewalls match static signatures and are blind to encrypted traffic and zero-day
> attacks. CogniSecure is an AI-driven next-generation firewall: it classifies traffic by
> *behaviour* using a five-model deep-learning ensemble, enforces Zero Trust policy, and — unlike
> a pure detector — **acts as a real inline firewall**, dropping attackers with kernel nftables
> rules in seconds. It pairs the AI with a deterministic protection layer that catches scans and
> floods even when the model is uncertain and is provably immune to feature-evasion. Every block
> comes with an explainable-AI rationale and a tamper-evident audit record. I built and verified
> it end-to-end: a live attacker VM is detected and cut off from a victim in ~6 seconds, with 54
> automated tests and a full metrics report.

**Three things that make it stand out:** (1) real enforcement, not just detection; (2) a layered
defense that is evasion-robust by construction; (3) explainability + audit for trust.

---

## 2. Live-demo runbook (what to run, in order)
```bash
# 0. one terminal, one command — brings up attacker + gateway + victim, runs the attack
make demo ARGS="--keep-up"

# 1. open the attack dashboard (the visual centerpiece)
open http://localhost:8000/attack          # SECURE → UNDER ATTACK → THREAT BLOCKED

# 2. show the real kernel enforcement on the gateway
docker compose -f lab/docker-compose.lab.yml exec sensor nft list table inet cognisecure

# 3. show the generated metrics + report
cat artifacts/demo/REPORT.md               # 5/5 checks, time-to-block, XAI, latency

# 4. (optional) brutal stress test
python -m scripts.brutal_test --api http://localhost:8000

# teardown
docker compose -f lab/docker-compose.lab.yml down -v
```
If you have 3 physical machines, run §2 of `docs/USAGE.md` instead and attack from the real
attacker PC — the dashboard and verification are identical.

---

## 3. Video script (≈3 minutes, shot by shot)

**Scene 1 — Hook (0:00–0:20).** Terminal + browser side by side. Say the problem: "Static
firewalls can't see behaviour or encrypted threats." Run `make demo ARGS="--keep-up"`.

**Scene 2 — The setup (0:20–0:45).** Show the attack dashboard at `/attack` in the SECURE state;
point at the topology: attacker → CogniSecure → victim. "The firewall sits inline between them."

**Scene 3 — The attack (0:45–1:30).** The dashboard flips to **UNDER ATTACK** (amber, pulsing).
Narrate the live threat feed: "nmap is scanning — watch the AI classify each flow as PORTSCAN and
explain *why*." Zoom the XAI factors (packet timing, port fan-out). This is the money shot:
detection + explanation in real time.

**Scene 4 — The block (1:30–2:10).** Dashboard flips to **THREAT BLOCKED** (red, link severed).
Cut to the terminal: `nft list table inet cognisecure` → the real `ip saddr … drop` rule. "That's
a kernel firewall rule — the attacker is now physically cut off." Show time-to-block ≈ 6s.

**Scene 5 — Proof & rigor (2:10–2:45).** Flash `artifacts/demo/REPORT.md` (5/5 checks), then
`make test` (54 passing) and the evasion-robustness number (1.0). "Verified, not hand-waved."

**Scene 6 — Close (2:45–3:00).** One line on production path (eBPF line-rate, real-traffic
calibration) to show you know the ceiling. End on the dashboard's BLOCKED banner.

**Recording tips:** dark terminal, large font; pre-build the image so there's no wait on camera
(`docker build …` beforehand, then `make demo` only runs the attack); keep the dashboard tab
visible throughout; record at 1080p.

---

## 4. Interview Q&A (anticipate these)

**Q: Why an ensemble of five models instead of one?**
Each captures a different view: CNN/LSTM/Transformer read the packet-size/timing *sequence*, the
GNN reads the host *communication graph* (lateral movement, coordinated C2 that per-flow models
miss), and the autoencoder gives an unsupervised anomaly score for zero-days. A learned
meta-classifier combines them — more robust than any single model.

**Q: How does it inspect encrypted traffic without decryption?**
It never touches payload. It uses TLS 1.3/QUIC handshake metadata (JA3-style fingerprint, cert
fields, SNI entropy) plus flow behaviour (packet sizes, inter-arrival times, beaconing
periodicity). Encrypted malware/C2 have distinctive behavioural signatures.

**Q: What stops an attacker from evading the ML model?**
The deterministic protection layer. It counts *behaviour over time* — distinct ports, connection
and SYN rates, auth-port attempts — not continuous features, so perturbing a flow's features
(PGD) doesn't change its decision. I measured this: evasion-robust rate 1.0 while the ML alone is
partly evadable. The two layers are complementary.

**Q: Is this a detector or a firewall?**
A firewall. Verdicts become real `nftables` rules in the kernel (`forward`/`input` chains, or
per-packet via NFQUEUE). In the live demo the attacker is dropped on the wire in ~6s and can no
longer reach the victim.

**Q: How do you keep false positives down / avoid blocking good traffic?**
Several guardrails: the DRL policy weighs false-positive cost, benign-looking flows are never
hard-blocked below threshold, anomalies route to an analyst unless extreme, and rules carry TTLs
that auto-expire. Honestly, on *unfamiliar real* traffic the synthetic-trained model does
over-flag — production needs calibration on the target network's baseline. I call that out as the
#1 production gap.

**Q: What's your accuracy, and is it real?**
0.996 accuracy / 0.0006 FPR on held-out synthetic; 0.975 on CIC-IDS2017 (meets the <2% FPR
target); weaker (0.75) on UNSW-NB15 and poor cross-dataset — I report that honestly, with
baselines. Cross-dataset generalization is a known hard NIDS problem.

**Q: What did *you* build vs. what was given?**
(Point to the real engineering.) The deterministic protection engine, the working enforcement
data plane (host/gateway/inline NFQUEUE), the nft-removal and privilege fixes that made capture +
enforcement actually work, the two new attack classes (DNS tunneling, lateral movement) with
retraining, input hardening + fail-safe, the automated live-attack demo with metrics, and the XAI
attack dashboard.

**Q: How would you take it to production?**
See `docs/PRODUCTION_READINESS.md`. A lot of the productionization is already done: auth is on by
default (prod refuses to boot insecure), TLS terminates at Caddy, the API sheds load under
overload, containers run least-privilege (cap-drop + read-only rootfs), there's a signed-release
pipeline with SBOM, Prometheus alert rules, and an XDP line-rate fast-path scaffold. The three
things genuinely left are inherently beyond one repo: real-traffic calibration (needs the target
network's baseline), certifying the XDP data plane at multi-Gbps (soak testing), and a proven
HA/failover run. The hard research parts and most of the hardening are done.

**Q: You said the dataset is synthetic — can that be a strength, not just a weakness?**
Yes. I packaged the generator into a *publishable, versioned dataset* (CogniSecure-Synth) with a
datasheet, reproducible seeds, checksums, and a benchmark harness (`scripts/export_dataset.py`,
`scripts/dataset_benchmark.py`, `docs/DATASET_DATASHEET.md`). It's a citable artifact others can
benchmark against, and it gives three aligned views — packet sequences, flow statistics, TLS
metadata — that no single public dataset provides together. I'm honest that it *complements* real
datasets (CIC-IDS2017/UNSW-NB15) rather than replacing them: synthetic for controlled, leak-free,
fully-labeled experiments; real traces for external validity and final calibration.

**Q: Trust and compliance?**
Every decision has an XAI rationale and lands in a hash-chained, tamper-evident audit log
(`/api/v1/audit/verify`), forwarded to the SIEM. Designed against NIST SP 800-207 (Zero Trust) and
ISO 27001.

---

## 5. One-line answers to keep ready
- **Time to block:** ~6 seconds (tunable via capture slice).
- **Tests:** 54 passing + brutal stress battery + evasion eval.
- **Latency:** sub-millisecond p50 detection.
- **Biggest limitation:** synthetic training → needs real-traffic calibration; userspace data
  plane → needs eBPF/XDP for line rate.
