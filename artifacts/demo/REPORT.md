# CogniSecure — Live Attack Demo Report
_Generated 2026-10-19T04:39:26+00:00_

## 1. What this demonstrates
A real attacker VM scans and brute-forces a victim VM **through** the CogniSecure inline gateway. The gateway inspects the forwarded traffic, detects the attack, and drops the attacker with real `nftables` rules — the victim is protected.

## 2. Topology
- **Attacker** `10.10.2.10` (dev segment)
- **Gateway** CogniSecure NGFW — forwards + inspects + enforces
- **Victim** `10.20.0.10` (servers segment)

## 3. Result
- Baseline victim reachable before attack: ✅
- Attacker detected & blocked: ✅
- Real `nft` drop rule installed: ✅
- **Time to block the attacker:** 7.11 s (first enforcement at 7.11 s)

## 4. What the firewall detected (attacker's flows)
| Label | Flows |
|---|---|
| RULE_MATCH | 3 |

Deterministic protection-engine trips during the attack:
| Detector | Trips |
|---|---|
| BRUTEFORCE | 1 |
| PORTSCAN | 23 |

The enforcing rule on the attacker: **BLOCK** (via `soar:PB-02`) — port scan: 32 ports / 1 hosts in 10s

## 5. System metrics
- Flows processed during run: **3982**
- Throughput: **25.1 flows/s**
- Detection latency p50 / p99: **0.763 / 11.161 ms**
- Rules created during attack: **112**
- API snapshots collected: 157

## 6. Model under test
- Ensemble accuracy (held-out synthetic): **0.9961**, macro-F1 **0.9934**, FPR **0.0006**
- Attack classes: 11 (incl. DNS_TUNNEL, LATERAL_MOVEMENT)
- Evasion robustness (deterministic layer): catch **1.0**, evasion-robust **1.0**

## 7. Verification checklist
| Check | Result |
|---|---|
| Baseline: victim reachable before attack | ✅ |
| Attack detected (attacker flows flagged) | ✅ |
| Attacker blocked by a firewall rule | ✅ |
| Real nft drop rule present on the gateway | ✅ |
| Attacker cut off from victim after block | ✅ |

## 8. Reproduce
```bash
make demo        # or: python -m scripts.demo
```
Artifacts: `artifacts/demo/metrics.json`, `artifacts/demo/timeseries.jsonl`, this report.
