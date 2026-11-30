# AI model validation

**Decision: the AI may recommend, but must not block by itself.** It is much better than the v1.2.0 model,
but it meets only one of the five [requirements](EXPERIMENTAL_METHODOLOGY.md#requirements-before-the-ai-may-block-by-itself)
for blocking.

The shipped model is gradient boosting, version `2fff253d71c0` (33 inputs, 0.9 MB). It is trained to
recognise **denial of service, port scans, brute force and DNS tunnels, and nothing else**. It cannot
recognise web attacks, malware, command and control, data theft or lateral movement. The method is in
[EXPERIMENTAL_METHODOLOGY](EXPERIMENTAL_METHODOLOGY.md), and every result is in `artifacts/experiments/`.

## Results: eight new lab sessions

The model, calibration and threshold were fixed before testing. Six of the 15 attack tools were never
used for training or tuning.

| Situation | Average over tools used in training | Average over new tools | False alarms |
|---|---|---|---|
| Attacker has its own address | 99.6% | **63.8%** | 0.12% (95% range across sessions 0.07–0.16%) |
| **Attacker shares an address with a normal user** | 98.7% | **62.6%** | 0.17% (0.11–0.23%) |
| Address with no recent activity (a 10% sample of flows) | 86.5% | **43.2%** | **1.37%** (0.83–1.76%) |

Attack flows detected, when the attacker shares an address:

| Used in training | Detected | New tool | Detected |
|---|---|---|---|
| ApacheBench HTTP flood | 99.8% | nping SYN flood | 97.1% |
| hping3 SYN flood | 100% | Random-order connect scan | 98.2% |
| hping3 UDP flood | 99.4% | Hex DNS tunnel | 96.7% |
| nmap SYN, connect, UDP | 99.8%, 99.2%, 100% | Connection flood | 83.7% |
| nmap slow scan | 90.1% | **Slowloris** | **0%** |
| hydra SSH (26 flows), base32 DNS tunnel | 100%, 100% | **OpenSSH-client brute force** | **0%** |

![Shipped model by tool](research/figures/4-round-2-results.svg)

**Why two are missed:** both resemble normal activity. The OpenSSH client tries to sign in once per
connection, like an ordinary SSH session. Slowloris holds quiet connections open. Nothing like
Slowloris was in the training data. In the replays, **the brute-force rule caught 7 of 8 OpenSSH-client
runs, but no rule caught Slowloris.**

## Real normal traffic

| Capture | Flows | v1.2.0 model | Shipped model |
|---|---|---|---|
| CTU-Normal-27 (not used for training or tuning) | 38,303 | **27.2%** flagged | **3 flows (0.008%)**; 95% Wilson interval 0.003–0.023% |
| CTU-Normal-27, a sample with no context | 3,680 | Not measured | 2 flows (0.05%) |

![False alarms on real traffic](research/figures/1-real-traffic-false-alarms.svg)

**Do not expect 0.008% on your network.**

- CTU-Normal-20, a similar capture from the same lab and month, was used for training. A model can tell
  our normal lab traffic from CTU traffic almost perfectly (ROC-AUC 0.9996).
- Round 1 models trained **without** CTU data flagged 0.9% (logistic regression), **57.8%** (gradient
  boosting) and **76.0%** (random forest) of CTU-Normal-27. This shows what can happen on a network unlike
  the training data. Round 2 did not repeat this test.
- It is one computer browsing in 2017. It was also scored once in round 1, although it was not used to
  choose anything.
- The Wilson interval treats flows as independent. They are not, so the real uncertainty is larger.

![Unfamiliar networks](research/figures/2-network-shift.svg)

## Is it ready to block?

| # | Requirement | Result |
|---|---|---|
| 1 | At most 0.1% false alarms on every external normal capture | **Met on the one held-out capture** (upper limit 0.023%) |
| 2 | Three external captures from two networks, including the protected one | **Not met:** one held-out capture |
| 3 | At least 90% recall for every tool | **Not met:** two tools at 0%, another at 83.7–85.3% |
| 4 | At least 90% precision when 1 flow in 1,000 is an attack | **Not met:** 35.9% (shared address) to 44.7%. Most alerts would be false |
| 5 | A 14-day shadow trial on the protected network | **Not met:** not done |

**No.** It meets one of the five requirements, and only on one capture. `NGFW_ML_ENFORCE=0` stays the
default.

## Other checks

| Check | Result |
|---|---|
| Training and live inputs match | PCAP, live tracking and the API give the same inputs, including with TCP options. **The first version of this test missed a real mismatch** (23 of 165 values), which is now fixed |
| Calibration | Expected calibration error of 2.2% (own address), 2.5% (shared) and **12.7% (no recent activity)**. Do not read scores as exact probabilities |
| Types | With a shared address, **only 17% of brute-force flows got the right type**, because the OpenSSH-client attack is missed |
| Speed and memory | See [TEST_REPORTS](TEST_REPORTS.md) |
| Loading | Changed, missing or added files are refused before loading. So are models for other features |
| Failure | If the model fails, traffic is marked *uninspected* and the rules keep working. If it gets stuck, rules still expire |
| Drift | Live inputs are compared with the training data. Retraining is suggested when at least three drift. Drift was not tested over time |
| GPU | Not needed or tested |

## Records

The audit log keeps every flagged flow, with the model version, threshold, **all 33 inputs**, score, type,
class probabilities, main reasons, what was done and the real outcome. A test repeats recorded decisions
from these records. It also keeps about 3% of flows judged normal, without their inputs. To keep all of
them, set `AUDIT_BENIGN_RATE=1`, which makes the log grow much faster. Flows decided by a rule do not
reach the model, so their record names the rule instead.

## What would change the decision

1. Labelled normal traffic from your network, and at least two other networks.
2. Training data with more kinds of slow attacks and password guessing, then tests with **other** tools.
3. The 14-day shadow trial.
4. Meeting all five requirements again on new data.
