> **Historical research document (project version 1.1).** It records the academic work and has not
> been updated. Some claims, commands and file names no longer apply, including "evasion-robust",
> "production-ready", worker throughput projections and the old dashboards. Public-dataset figures
> were not re-measured for 1.2.0. See [PRODUCTION_ACCEPTANCE_REPORT](../PRODUCTION_ACCEPTANCE_REPORT.md)
> for what has been verified.

# CogniSecure — Evaluation on Real Public Datasets

All numbers below come from **real, published benchmark datasets** (not the synthetic
generator). They were produced by `scripts/benchmark.py`, which trains the full hybrid
ensemble on each dataset and compares it against a Random Forest and Logistic Regression on
the identical features — the classifiers the intrusion-detection literature actually uses.

> These datasets are flow-statistics CSVs (CICFlowMeter / UNSW feature sets). They contain **no
> packet sequences and no TLS handshake metadata**, so the sequence branch of the CNN/LSTM/
> Transformer sees zeros and those members learn from the tabular vector only. The synthetic
> generator remains the only source that exercises the packet-sequence and encrypted-metadata
> paths end to end.

## 1. Within-dataset — CIC-IDS2017

70/15/15 stratified split, SMOTE-Tomek on the training split only, 8 attack classes, ~44k flows.

| Model | Accuracy | Macro-F1 | Detection rate | False-positive rate |
|---|---|---|---|---|
| **CogniSecure ensemble** | 97.5% | 0.853 | 97.6% | **0.92%** |
| Random Forest | 99.7% | 0.885 | 99.9% | 1.08% |
| Logistic Regression | 96.9% | 0.778 | 99.9% | 11.6% |

On CIC-IDS2017 the tree ensemble is marginally ahead on accuracy/macro-F1 — a well-documented
result (Random Forest is very strong on CICFlowMeter statistics). CogniSecure matches it within
a couple of points and has the **lowest false-positive rate**, which is what governs analyst
workload. Per-member accuracy: LSTM 0.98, Transformer 0.99, GNN 0.98; the CNN member collapses
(0.46) because there are no packet sequences for it to convolve — the meta-learner correctly
down-weights it.

## 2. Cross-dataset generalisation — train CIC-IDS2017, test CSE-CIC-IDS2018

Same feature schema, different network and year. Benign-vs-attack, 32k test flows.

| Model | Accuracy | Detection rate | Precision |
|---|---|---|---|
| CogniSecure ensemble | 34.6% | 27.1% | 0.88 |
| Random Forest | 33.3% | 20.3% | 0.90 |

**Both models collapse.** This is the single most important honest finding: a NIDS trained on
one network's traffic does **not** transfer to a different network, even with the same feature
extractor and attack families. It is a well-known, published limitation of flow-based intrusion
detection, and it is exactly why the system includes **drift detection**, **continuous
retraining**, **shadow-mode promotion**, and **federated learning** — a single static model is
not deployable across environments. Any capstone claim of "99% accuracy" that does not show a
cross-dataset number is hiding this effect.

## 3. Harder protocol — UNSW-NB15 official train/test split

The dataset's own train (82k) / test (175k) split, whose distributions differ by design.

| Model | Accuracy | Macro-F1 | Detection rate | False-positive rate |
|---|---|---|---|---|
| **CogniSecure ensemble** | 75.0% | 0.288 | 65.9% | **0.55%** |
| Random Forest | 72.9% | 0.358 | 96.5% | 26.0% |

The official UNSW split is notoriously hard (the train/test shift is deliberate). CogniSecure
beats RF on accuracy and has a **47× lower false-positive rate** (0.55% vs 26%), at the cost of
recall — the calibrated alert threshold is conservative. RF flags almost everything (96.5%
recall) but at a 26% false-positive rate that would bury a SOC. This is the precision/recall
trade-off made explicit; the threshold is tunable per deployment.

## 4. Throughput and latency (`scripts/loadtest.py`, 2-core container)

| Configuration | Best throughput | p50 latency | p99 latency |
|---|---|---|---|
| PyTorch full ensemble (batch 256) | **3,655 flows/s** | 0.27 ms/flow | 0.33 ms/flow |
| ONNX ensemble + GNN (batch 1024) | 2,661 flows/s | 0.37 ms/flow | 0.42 ms/flow |

Pure inference is ~0.3 ms/flow. The ~6–7 ms/flow seen in the live pipeline is dominated by the
**per-alert XAI explanation** (occlusion re-runs the model), which only applies to flagged
flows. Inference workers are stateless behind the Redis stream bus and scale ~linearly:
one worker ≈ 3.6k flows/s on 2 cores, so **~36k flows/s across 10 workers** is a reasonable
projection (validate with a real load generator per deployment). Line-rate enforcement still
requires pushing the resulting rules to XDP/eBPF or DPDK; the AI tier is a decision plane, not
the data plane.

## 5. Networked federated learning (`scripts/federated_network.py`)

Three organisations (bank / hospital / ministry), non-IID data, **real HTTPS + mutual TLS**,
**X25519 ECDH pairwise-mask secure aggregation** — the coordinator never sees raw data or any
individual unmasked update, and unenrolled clients are rejected at the TLS layer.

| Setting | Global accuracy | Detection rate | FPR |
|---|---|---|---|
| Federated (10 rounds, secure aggregation) | 94.4% | 93.2% | 0.6% |

The in-process simulation (`scripts/federated_demo.py`) additionally shows a poisoning
participant dropping FedAvg detection from 95.8% to 48.5%, with robust aggregation restoring
it to 99.0%.

## Honest summary for the report

* On a **single network** (CIC-IDS2017) CogniSecure is competitive with the strongest classical
  baseline and has a lower false-positive rate.
* **Across networks** (2017→2018) it — like every flow-based model — does not generalise, which
  is why the operational features (drift, retraining, federation) exist.
* The synthetic 99.6% figure is an **upper bound on a controlled distribution**, useful for
  exercising the full pipeline (sequences, encrypted metadata, graph, RL, SOAR) end to end, and
  should always be reported alongside the real-dataset numbers above, never instead of them.
