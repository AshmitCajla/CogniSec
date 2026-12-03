# AI model validation

**Decision: the AI may recommend, but must not block by itself.** It is much better than the v1.2.0 model,
but it meets only one of the five [requirements](EXPERIMENTAL_METHODOLOGY.md#requirements-before-the-ai-may-block-by-itself)
for blocking.

The shipped model is gradient boosting, version `2fff253d71c0` (33 inputs, 0.9 MB). It is trained to
recognise **denial of service, port scans, brute force and DNS tunnels, and nothing else**. It cannot
recognise web attacks, malware, command and control, data theft or lateral movement. The method is in
[EXPERIMENTAL_METHODOLOGY](EXPERIMENTAL_METHODOLOGY.md), and every result is in `artifacts/experiments/`.

## Round 5: round 4's three rule gaps, on twelve never-recorded tools

**Planned before its test data existed** (commit `ee82c8e`, change 1 in `0b3bb28`; plan in
[EXPERIMENTAL_METHODOLOGY](EXPERIMENTAL_METHODOLOGY.md#round-5-planned-before-any-of-its-test-data-was-recorded)).
Ten new sessions (`r5test-*`), 0 packets dropped, every tool exited 0. Rules replayed once, the shipped
model scored once. Results: `artifacts/experiments/round-5/results.json` and `artifacts/experiments/rules/round-5-*`.

| Attack runs caught | Rules before (`282fd5a`) | Rules after (`0b3bb28`) | Model (`2fff253d71c0`) | Rules or model, after |
|---|---|---|---|---|
| Kept-alive floods (ab `-k`, HTTPS, curl) | 0 / 13 | **12 / 13** | 0 / 13 | 12 / 13 |
| ACK scans (hping3, nping, nmap Maimon) | 3 / 13 | **13 / 13** | 13 / 13 | 13 / 13 |
| DNS tunnels on one port (slow, dig, MX) | 0 / 12 | **12 / 12** | 5 / 12 | 12 / 12 |
| Other new tools (nmap NULL, ICMP flood, TLS handshake flood) | 9 / 12 | 9 / 12 | 5 / 12 | 9 / 12 |
| Known tools | 20 / 20 | 20 / 20 | 20 / 20 | 20 / 20 |
| **Normal sources affected (400)** | 0 | **15 alerted (alert only; 0 limited or blocked)** | 11 false alarms in 13,528 normal flows | |

**Misses and false alarms, explained after the scored replay (nothing was changed):**
- **False alarms.** All 15 alerts are `REQUEST_FLOOD` on normal users. Their 61 busy connections all go to
  port 80 with 25-42 requests at 14-187 a second: the new `page_keepalive` activity (a heavy page of up to
  150 resources over 4-6 kept-alive connections), which the plan added because it might look like this.
  It did. In development (rounds 1-4, CTU) no normal connection had more than 12 (lab) or 22 fast requests,
  so the limit of 25 was fitted to traffic that had no heavy page loads. **The rule cannot tell a heavy
  HTTP/1.1 page load from a small kept-alive flood.** It stays alert-only.
- One `py_tls_keepalive_flood` run used only 2 connections (160 requests each): below 3 connections and
  300 requests. Missed.
- `hping_icmp_flood` 1/4 (the ICMP rule needs 200 packets a second; three runs were slower); the model
  sees no ICMP. `py_tls_conn_flood` is caught by the rules; the model flags 0.2% of its flows.
- `ACK_SCAN` also alerted on every nmap NULL run (their probes get resets too). Correct, but not designed for.

**What this means.** The three gaps are closed for detection (37 of 38 runs, from 3 of 38). The cost is
a false-alarm problem in the kept-alive rule on realistic page loads, found only because the plan included
them. Fixing it needs new limits designed on round 5 (now studied) and a round 6 to measure them.

## Round 4: eight more new tools, new rules and a model trained on more tools

**Planned before its test data existed** (commit `ff8eb46`; plan in
[EXPERIMENTAL_METHODOLOGY](EXPERIMENTAL_METHODOLOGY.md#round-4-planned-before-any-of-its-test-data-was-recorded)).
Ten new sessions, 0 packets dropped, every tool exited normally. The eight round 4 tools had never been
recorded for any split. Results: `artifacts/experiments/round-4/` and `artifacts/experiments/rules/round-4-*`.

**Model, flow level** (new tools; "shared" is the attacker sharing an address with a normal user):

| Situation | Shipped (`2fff253d71c0`) | Candidate (`8dcefdec2fd1`, trained with round 3's tools too) |
|---|---|---|
| Own address | 62.1% | **74.9%** |
| Shared address | 60.1% | **64.4%** |
| No recent activity | 21.3% | **67.8%** |
| False alarms, shared address | 0.21% | 0.16% |
| False alarms, no recent activity | **1.10%** | **1.04%** |
| CTU-Normal-27 false alarms (not unseen) | 3 of 38,303 (0.008%) | 17 of 38,303 (0.044%) |
| Calibration error, shared address | 1.7% | 1.0% |

| New tool | Shipped, shared | Candidate, shared |
|---|---|---|
| nmap Xmas scan | 86.3% | 100% |
| nmap ACK scan | 95.0% | 99.1% |
| Python UDP scan | 100% | 100% |
| UDP spray (random ports) | 99.5% | 98.3% |
| TXT DNS tunnel | 100% | 100% |
| Slow read | **0%** | 17.5% (100% with its own address) |
| **Keep-alive HTTP flood** | **0%** | **0%** |
| **medusa SSH brute force** | **0%** | **0%** |

**The shipped model was not replaced.** The candidate is better on most measures, but the rule fixed
before testing needed 5 more points with a shared address (it gained 4.3), and false alarms of at most
1% in every view (1.04% with no recent activity; the shipped model also exceeds it, at 1.10%). It also
raised more false alarms on CTU-Normal-27. The candidate is kept outside the repository.

**Rules** (replayed once on the new sessions; the new rules were designed on rounds 1-3):

| | Rules before (`ae7d48a`) | Rules after (`ff8eb46`) |
|---|---|---|
| Runs of the 8 new tools caught | 19 of 40 (47.5%) | **25 of 40 (62.5%)** |
| Runs of known tools caught | 33 of 35 | **35 of 35** |
| Normal sources alerted, limited or blocked (400) | 0 | **0** |

Newly caught: slow read 0/5 to 5/5 (`slow_request`), medusa 4/5 to 5/5 (`bruteforce_suspect`), base32
DNS tunnel 2/4 to 4/4. Still missed by the rules: the TXT DNS tunnel (one flow carries every query, and a
flow reports only its first name), the keep-alive HTTP flood (a flood inside a few connections) and the
nmap ACK scan (its probes are answered with resets, which the rules do not count as failures).

**Runs caught by rules or model** (the model needs at least 5 alerting flows from the attacker's own
address): the 8 new tools went from **29 of 40 (72.5%)** with the rules and model before, to **35 of 40
(87.5%)** with the rules after, with either model. Only the keep-alive HTTP flood was missed by everything.
Known tools: 35 of 35.

**A correction.** The first run-level count fed the model flows without their eight context inputs, so
its numbers were wrong and were discarded before anything was reported. The count above uses the
dataset's real inputs (`scripts/ai_round4.py runs`).

**What this means.** The rules are where the gain came from, and they need no trust in the model. The
three remaining rule misses were found on these test sessions, so fixing them now would be tuning on
test data: a fix needs a round 5 to be measured. AI blocking stays off.

## Round 3: ten new sessions and seven new attack tools

**The latest and hardest test.** The plan, code and rule for replacing the model were committed (`c508d6c`)
before any of this test data was recorded. None of the seven tools had been in any earlier data. The sessions also have new normal activity
that looks like attacks: idle connections waiting for an answer, and bursts of short SSH commands.

| Situation | Model | Average over known tools | Average over new tools | False alarms |
|---|---|---|---|---|
| Attacker has its own address | Shipped | 99.4% | **53.8%** | 0.08% |
| | Candidate | 99.5% | **64.6%** | 0.12% |
| **Attacker shares an address with a normal user** | **Shipped** | 98.2% | **49.1%** | 0.15% |
| | Candidate | 98.7% | **52.0%** | 0.16% |
| Address with no recent activity (a 10% sample of flows) | Shipped | 85.1% | **21.6%** | 0.73% |
| | Candidate | 85.0% | **14.5%** | 1.39% |

New tools, when the attacker shares an address:

| Tool | Flows | Shipped | Candidate |
|---|---|---|---|
| nmap FIN scan | 1,223 | 96.3% | 98.2% |
| netcat scan | 523 | 94.6% | 84.5% |
| curl HTTP flood | 3,521 | 90.1% | 92.4% |
| Paramiko SSH brute force | 156 | 62.8% | 66.7% |
| **Slow POST** | 806 | **0.0%** | 22.3% |
| **base64 DNS tunnel** | 595 | **0.0%** | **0.0%** |
| **nping UDP flood** | 6 | **0.0%** | **0.0%** |

**The shipped model was not replaced.** Two of the four conditions failed. With a shared address, the
candidate detected 2.9 points more of the new tools, and the rule needed 5. Its false alarms with no
recent activity were 1.39%, and the limit was 1%. It was better in some ways, but we kept to the rule. The
candidate (`e810a4309b2e`) is gradient boosting too, and is kept outside the repository.

- **Expect about half of new attacks to be missed, or more.** The average hides big differences between tools.
- **In the replays, rules caught all 6 runs of the base64 DNS tunnel (alert only) and the Paramiko attack, but none of Slow POST or the nping UDP flood.**
- nping sent most of its packets in one flow, so there are only 6 flows with a shared address. Its result is very uncertain.
- With a shared address, DNS tunnels had a recall of 18.5% and brute force 69.0% (right type, all tools together). Precision was above 99%.
- When 1 flow in 1,000 is an attack, precision was 55.1% (own address), 37.6% (shared) and 7.5% (no recent activity).
- Expected calibration error was 3.6%, 4.2% and 11.1%.
- *Select* had four tools that were not in training. All three models scored similarly on it: 0.830 for gradient
  boosting, 0.829 for random forest and 0.818 for logistic regression. Random forest is not simpler here. Under the plan's rule,
  logistic regression (0.012 behind) was too far behind, although it detected more of those new tools (71.2%
  against 66.0%).
- In five-fold cross-validation on `train`, split by session, one fold had no attacks (it was CTU-Normal-20).
  The saved results show `NaN` for it. Over the other four, mean recall was 95.7% (logistic
  regression), 100.0% (gradient boosting) and 99.9% (random forest). **Those folds contain the same tools as
  training, so they say nothing about new attacks.**
- Normal traffic differed from the training data. The largest PSI values were 1.6 in the new sessions and 2.6 in
  CTU-Normal-27, against a usual alarm level of 0.2. Even the lab's own normal traffic had changed.
- Of the test rows, 1,845 of 76,190 also appeared in training. The results without them are saved. Classes were
  uneven in training (94,103 denial-of-service flows but only 229 brute force), so each tool was capped at 600 flows
  per session and view, and classes were weighted.

The six-tool results below are from round 2. **Those sessions have since been studied and used for
development, so the round 3 results are the better guide to new attacks.**

## Round 2: eight new lab sessions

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
Slowloris was in the training data. In the rc2 replays, **the brute-force rule caught 7 of 8 OpenSSH-client
runs, and the new Slowloris rule alerted on 5 of 8 Slowloris runs.** That rule was added after these sessions
had been studied, so this is not a test of unseen attacks.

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
- It is one computer browsing in 2017. **It has been scored in all three rounds, so it is not unseen data.**
  In round 3, the candidate flagged 18 flows (0.047%) and the shipped model 3 again.
- The Wilson interval treats flows as independent. They are not, so the real uncertainty is larger.

![Unfamiliar networks](research/figures/2-network-shift.svg)

## Is it ready to block?

| # | Requirement | Result |
|---|---|---|
| 1 | At most 0.1% false alarms on every external normal capture | **Met on the one held-out capture** (upper limit 0.023%) |
| 2 | Three external captures from two networks, including the protected one | **Not met:** one held-out capture |
| 3 | At least 90% recall for every tool | **Not met:** in round 3, three of the seven new tools were at 0% |
| 4 | At least 90% precision when 1 flow in 1,000 is an attack | **Not met:** 7.5–55.1% in round 3, depending on the situation |
| 5 | A 14-day shadow trial on the protected network | **Not met:** not done |

**No.** It meets one of the five requirements, and only on one capture. `NGFW_ML_ENFORCE=0` stays the
default.

## Other checks

| Check | Result |
|---|---|
| Training and live inputs match | PCAP, live tracking and the API give the same inputs, including with TCP options. **The first version of this test missed a real mismatch** (23 of 165 values), which is now fixed |
| Calibration (round 2) | Expected calibration error of 2.2% (own address), 2.5% (shared) and **12.7% (no recent activity)**. Do not read scores as exact probabilities |
| Types (round 2) | With a shared address, **only 17% of brute-force flows got the right type**, because the OpenSSH-client attack is missed |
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
2. Training data with more kinds of slow attacks, password guessing and DNS tunnels, then tests with **other** tools.
   Round 3 tried this only with tools that we already had. It was not enough.
3. The 14-day shadow trial.
4. Meeting all five requirements again on new data.
