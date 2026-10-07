# Firewall Hardening — making CogniSecure a *proper*, bulletproof NGFW

This documents the hardening pass that turned the detection prototype into a firewall that
enforces reliably, defends in depth, and cannot be taken down or trivially evaded. It maps
directly onto the proposal's **Phase 8 (adversarial robustness)** and the "from detection to
prevention" impact goal.

## The problem it solves

The original pipeline was **detection-centric**: every verdict flowed through the ML ensemble,
so coverage depended on model confidence, a crafted flow could in principle slip past, a model
error let traffic through un-inspected, and the enforcement layer had correctness/robustness
gaps. A real firewall needs a deterministic floor under the AI.

## What changed

### 1. Deterministic protection engine (new) — `ngfw/firewall/protections.py`
A stateful fast-path that runs **before** the ML engine and stops well-known attacks on
*behaviour over time*, independent of any model:

| Detector | Trips on | Action |
|---|---|---|
| `portscan` | one source hitting many distinct ports/hosts with tiny no-data probes | BLOCK |
| `syn_flood` | many half-open (SYN, no reply) connections from one source | BLOCK |
| `brute_force` | repeated connections from one source to an authentication port | BLOCK |
| `conn_flood` | a flat flood of connections from one source | RATE_LIMIT |
| `udp_flood` | a flood of UDP flows from one source | RATE_LIMIT |

Properties that make it "bulletproof": thresholds are all configurable (`NGFW_PROT_*` env),
state is per-source and **LRU-bounded** (`max_sources`) so a spoofed-source flood can't exhaust
memory, and because it counts *tuples and rates* rather than continuous features, it is **immune
to feature-space (PGD) evasion** — see §4.

### 2. Fail-safe, not fail-open — `ngfw/firewall/pipeline.py`
The ML call is wrapped: if `engine.predict` throws, the deterministic layer still enforces and
every remaining flow is surfaced as `UNINSPECTED/MONITOR` and logged, instead of being silently
allowed. Security degrades gracefully without nuking availability. (`summary().model_errors`
counts occurrences.)

### 3. Input hardening — `ngfw/api/server.py`
`/api/v1/flows` is now bounded so a malformed/oversized payload cannot OOM the firewall:
`dst_port` range-checked, `packet_sizes`/`packet_iats_ms` capped (`MAX_SEQ_LEN`), feature dict
capped (`MAX_FEATURES`), string fields length-capped, and the batch capped
(`MAX_FLOWS_PER_REQUEST`, HTTP 413 over the limit).

### 4. Correct enforcement — `ngfw/firewall/enforcer.py`
Two real bugs fixed:
- **Rules were rendered but never applied.** The pipeline created the enforcer without
  `execute=True`, so even with `NGFW_BACKEND=nftables` nothing reached the kernel. Now gated on
  `NGFW_EXECUTE=1`.
- **Expired rules were never removed.** `remove()` emitted a placeholder handle, so TTL expiry
  silently did nothing and blocks accumulated forever. It now looks the handle up by comment via
  `nft -a list` and deletes for real (both halves of an ISOLATE included).
- Added **host mode** (`NGFW_FW_MODE=host`, `input` chain) so the firewall can protect the
  machine it runs on, alongside the original `forward` gateway mode.

## Layered-defense robustness result (Phase 8)

`python -m scripts.layered_robustness --model artifacts/model` → `artifacts/layered_robustness.json`

| Attack campaign | ML per-flow detection | Deterministic (clean) | Deterministic (feature-evaded) |
|---|---|---|---|
| Port scan | 1.00 | caught @15 flows | **caught @15 (unchanged)** |
| SSH brute force | 1.00 | caught @12 | **caught @12 (unchanged)** |
| Connection flood (DoS) | 1.00 | caught @150 | **caught @150 (unchanged)** |
| SYN/UDP flood (DDoS) | 0.996 | caught @150 | **caught @150 (unchanged)** |

**Finding:** deterministic catch rate 1.0, and **evasion-robust rate 1.0** — perturbing the
continuous flow features (as PGD does to fool the ML, per `scripts/adversarial.py`) does not
change the deterministic layer's decision at all. The two layers are complementary: the ML
generalises to novel/encrypted threats; the deterministic layer is an evasion-proof floor for
behavioural attacks.

## Tests
`tests/test_protections.py` (13) covers every detector, benign traffic, window expiry, the
memory bound, housekeeping, config, and the input-validation bounds. `tests/test_engine_api.py`
adds an in-pipeline scan-block test and a fail-safe (model-error → MONITOR) test. Full suite:
**41 passed, 1 skipped**.

## Operational notes
- `NGFW_PROTECTIONS=0` disables the deterministic layer; `NGFW_PROT_<NAME>=<int>` tunes a
  threshold (e.g. `NGFW_PROT_SCAN_DISTINCT_PORTS=10`).
- The bundled model was retrained under current dependencies (the old pickle was incompatible
  with scikit-learn ≥1.7); the previous model is preserved in `artifacts/model.bak/`.
- ONNX exports were moved to `artifacts/model.bak/onnx-stale/` because they predate the retrain;
  the API/worker fall back to the fresh PyTorch engine. Re-export with `onnx` installed
  (`python -m ngfw.serving.onnx_export`) or via the Docker build for the scaled worker path.

## Attack-class expansion (done)
Two MITRE-aligned classes were added to the ML ensemble, taking it from 9 to 11 classes:
- **`DNS_TUNNEL`** — covert exfil/C2 over DNS (port 53): sustained, high query volume, oversized
  answers, internal→external.
- **`LATERAL_MOVEMENT`** — east-west spread over admin protocols (SMB/RDP/WinRM/SSH),
  internal→internal, after a foothold (a distinct communication-graph signature for the GNN).

This touched the schema, the synthetic generator (flow signatures + endpoints + mix), the
severity map, and the DRL state dimension (`STATE_DIM = len(ATTACK_CLASSES) + 7`, now derived so
future classes stay consistent). The detection model **and** the RL policy were retrained.

Held-out synthetic recall: **DNS_TUNNEL 0.990, LATERAL_MOVEMENT 0.976**, all 11 classes ≥0.976,
overall accuracy 0.994, benign→attack FPR 0.000. (Synthetic — real-world will be lower; the
real-dataset benchmarks in `artifacts/benchmarks/` predate this and should be re-run with
`make benchmark` once `data/` is present.)

## Recommended next
A true line-rate data plane (eBPF/XDP or DPDK) beyond the NFQUEUE inline path; real-dataset
re-benchmarking of the 11-class model.
