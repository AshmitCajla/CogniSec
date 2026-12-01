# CogniSecure: capstone technical report

**An AI-assisted next-generation firewall whose claims come from experiments**

Capstone project CPG 188, Thapar Institute of Engineering & Technology. Team: Ashmit Cajla, Aakash
Chandra, Aastha Garg, Ananya and Ragini. Mentor: Dr. Sachin Kansal. Version 2.0.0-rc2, December 2026.

> This describes the product as it is. Older academic documents, in [research/](research/), are historical.
> **The team should check this report, the references and the university's rules, including its rules on AI
> tools, before submitting it.** An AI coding assistant did much of version 2's engineering, experiments
> and writing.

## Abstract

CogniSecure combines a verified Linux firewall, detection rules, an AI traffic model, Zero Trust access
decisions and guided incident response, all with human approval for AI actions. A review of version 1.2.0
found that **its inline rules blocked normal users**: in one live test, only 17 of 240 ordinary
connections worked. Its AI scored 99.5% on synthetic data but wrongly flagged 27.2% of one real capture
of normal traffic.

We rebuilt the rules to judge how connections *turn out*. Replayed over 36 lab sessions, they affected no
normal users (300 before, counted once per session), and 165 of 190 attack runs triggered a rule (139
before). They made no block or limit decisions on 1.16 million real packets (6,605 before).

We also rebuilt the AI on real packets, using a planned experiment. Logistic regression did at least as well
as a five-part deep ensemble. A check after the test then showed that the near-perfect scores relied on a
**shortcut**: in our lab, attackers never sent normal traffic. A second planned round, tested on new
recordings, gave more realistic results. With attackers sharing normal users' addresses, the shipped model
detected 98.7% of attack flows from known tools, but **62.6% from new ones and none from two of them**
(averages over tools). It flagged 0.008% of one held-out real capture. A similar capture was used in
training, so **this is not an expected rate for other networks.** The model meets one of five requirements
for blocking by itself, and only on one capture, so it recommends and people decide. **The product is a
research and demo release, not a production firewall.**

## 1. Problem

Most traffic is now encrypted, attacks change quickly, and firewall mistakes can disconnect real
users. AI is often presented as the answer, with accuracy above 99%. Those figures frequently come from
synthetic or flawed data, random splits that leak information, or class balances unlike real traffic
[1–4]. **A firewall that blocks normal users is itself a cause of outages.**

## 2. Objectives

1. Enforce decisions in the Linux kernel, confirm that they took effect, and report failures truthfully.
2. Detect common network attacks without blocking normal use.
3. Find out, with a fair test, whether deep learning helps here.
4. Measure AI on real packets, including new attack tools and a capture from another network.
5. Keep people in control, with approvals, limits, an audit log and an emergency stop.
6. Make every claim repeatable, and report failures as openly as successes.

## 3. Limits of existing work

| Issue | What is known | What we did |
|---|---|---|
| Synthetic or unrealistic data | Intrusion detection results often do not carry over to real networks [1] | Real tools and packets, and tests on real captures |
| Errors in public datasets | CIC-IDS2017 and 2018 contain errors in labels and features [4] | Strict labels. No claims from public CSV data |
| Data leaks and shortcuts | Common in security research [2] | Split by capture, search for shortcuts, and publish ours |
| Base rates | When attacks are rare, even a low false-alarm rate can make most alerts false [3] | Precision calculated at 1 in 100 and 1 in 1,000 |
| **Our own version 1.2.0** | 99.5% on synthetic data, all tests passing, **but normal users were blocked** | Reproduced and fixed, with realistic tests |

## 4. Threat model

**Assets:** network availability, protected systems, administrator access, the audit log and the model.

**Attackers considered:** outside and inside attackers who scan, flood, guess passwords or tunnel over DNS; a
compromised computer that is also used normally; someone attacking the management API; and a stolen
sensor key.

**Attackers not covered:** someone with root access on the server, a malicious administrator, physical
access, and traffic that does not cross the gateway. Anyone who can **forge addresses** may be able to get
others blocked. Protected, trusted and management addresses are exempt from automated blocks. See
[SECURITY](SECURITY.md).

## 5. Architecture

```
packets → tcpdump or NFQUEUE → flow tracker (how did each connection end?)
                                   │
               inline rules        ▼
               (fast) ───────►  API: trusted? → existing rule? → rules → AI model
                                   │
                                   ▼
               shadow mode, guardrails, approval → nftables transaction → read back → audit log
```

| Decision | Why |
|---|---|
| Replace the whole rule set in one transaction, then read it back | There is no partial state. *Enforced* is shown only after the kernel confirms it |
| Judge outcomes, not first packets | Opening many connections is normal, but having them fail is not |
| One extractor for training and live use | Their differences made the old results meaningless |
| Track decisions and rule states separately | A failed or simulated rule can never look like a block |
| AI recommends by default | The evidence does not support automatic blocking |
| Fail open for traffic, fail closed for access decisions | A fault should not cut off the network, and old trust data should not allow access |

See [ARCHITECTURE](ARCHITECTURE.md).

## 6. Detection methods

**Rules.** Connections are classified as established, empty, refused, half-open or unanswered. Rules count
failures, not attempts. Slow scans use a cumulative-sum variant of Threshold Random Walk [5]. It counts each
target only on first contact and has no short time window, so scanning slowly does not avoid it.
**Because of these changes, the paper's error guarantees do not apply.** It only raises alerts by default.

**AI.** There are 33 inputs: amounts, timing and outcome, details of plain DNS names, and the source's activity
in the last 60 seconds. Addresses, ports, TCP windows and sizes that include headers are left out, because
they can identify a tool. The models we compared include a graph network based on E-GraphSAGE [6]. The
shipped model is gradient boosting, with calibrated scores.

## 7. Data and method

| Source | Used for |
|---|---|
| 36 lab sessions: 15 attack tools and normal activity, with IPv4, IPv6, and varied delay and loss | Training, selection, calibration and lab tests |
| CTU-Normal-20 (Windows; real normal browsing) [7] | Training |
| CTU-Normal-27 (Kali Linux; real normal browsing) [7] | Held-out test for false alarms |

Whole captures are split. Six tools are used only for testing. Each round's plan and code were committed
before its test results, and Git shows the order. Round 2's plan came before its new sessions were
recorded. **One mistake:** two source files were missing from the first commits of round 1's plan. They
were added before any session of the final recording had finished. See
[EXPERIMENTAL_METHODOLOGY](EXPERIMENTAL_METHODOLOGY.md) and [DATASET_METHODOLOGY](DATASET_METHODOLOGY.md).

## 8. Results

| Question | Result |
|---|---|
| v1.2.0 AI on real normal traffic | 27.2% false alarms (CTU-Normal-27) |
| v1.2.0 inline rules on ordinary connections | 17 of 240 worked. **Now 240 of 240** |
| Deep ensemble or logistic regression? | Round 1, new tools: 98.5% and **99.9%**. Lab false alarms: 1.08% and **0.60%**. **The shortcut affects these scores** |
| Round 1 recall with shared addresses | From 100% to **0%** for two attacks |
| Round 2, shared addresses | Known tools 98.7%, **new tools 62.6%**, Slowloris and OpenSSH client **0%** |
| **Round 3, shared addresses, seven completely new tools** | Shipped model **49.1%**, new candidate **52.0%**. The candidate did not meet the rule set in advance, so it was not used |
| Shipped model on CTU-Normal-27 | 3 of 38,303 flows (0.008%) |
| Round 1 models trained without CTU data, on the same capture | **58–76%** false alarms for complex models, and 0.9% for logistic regression |
| Precision at 1 attack in 1,000 flows | Round 2: 35.9–44.7%. Round 3: 7.5–55.1% |
| Rules, on 36 lab sessions | Normal users wrongly affected: 300 → **0**. Attack runs caught: 139 (1.2.0) → 165 (rc1) → **170** (rc2) of 190 |
| rc2 rules, on 10 new sessions | **52 of 70** attack runs caught. No normal users affected |
| New packet parser against the old one | **0** differences in 8.7 million packets |

![Round 1 shortcut](research/figures/3-round-1-shortcut.svg)

![Round 2 results](research/figures/4-round-2-results.svg)

Kernel, failure, browser, security and performance results are in [TEST_REPORTS](TEST_REPORTS.md). Full AI
results, including the ablation studies, are in [AI_EXPERIMENTS](AI_EXPERIMENTS.md).

## 9. Discussion

1. **Test realistic use, not just features.** All of 1.2.0's tests passed while it blocked normal users. A
   busier test failed on the first run.
2. **Suspect near-perfect results.** A plan made in advance did not catch our shortcut. Asking how real
   attackers differ from our lab did.
3. **Start with simple models.** The shared extractor and better data mattered more than a complex model.
4. **Safety must cover every path.** "AI only recommends" applied to firewall rules, but not to access
   sessions. Restoring a backup could also cancel an emergency stop.
5. **Cause real failures.** A simulated full disk passed, but a real one found a bug that wrote the same record
   more than once.

6. **An average can hide failure.** Round 2's 62.6% for new tools fell to 49.1% with seven different tools, and
   three were missed completely.
7. **Run the whole system.** A live ping flood showed that a victim could be rate-limited, and that 1,000
   pings could stop the passive sensor. Unit tests had passed. An empty Grafana file also passed every
   file check, until Grafana was run.

See [RESULTS_AND_DISCUSSION](RESULTS_AND_DISCUSSION.md), including the threats to validity.

## 10. Security evaluation

The team found 7 critical and 13 high-severity problems in 1.2.0. All are fixed and tested except one
high-severity item: the scale-out workers, which are not implemented. **No independent penetration test has
been done.** See [V2_SECURITY_ASSESSMENT](V2_SECURITY_ASSESSMENT.md).

## 11. Limitations

- No physical network hardware, production traffic, long-term use or independent repeat of the work.
- One lab, plus real normal traffic from two computers in 2017. No real attacks.
- Four kinds of attack. New kinds can be missed completely. The AI detected about half of the new tools' flows, on average.
- TLS and QUIC handshakes and encrypted DNS are not analysed.
- It runs on one server, without failover. Two-step sign-in codes can be phished.
- The project has no licence, so it cannot be distributed.
- Forged addresses can get others blocked.
- It has no licence yet, so it should not be shared.

## 12. Future work

The most important step is **labelled traffic from other networks**, followed by a 14-day shadow trial. The
full list is in [ENGINEERING_PROGRESS](ENGINEERING_PROGRESS.md#next-steps-in-order).

## 13. Conclusion

The main result is not an accuracy score. A working product with 99.5% accuracy and passing tests was
blocking its users, and the first attempt at a better AI took a shortcut that its planned test missed.
Realistic tests, new data and honest reporting exposed both. The rules are now much safer in our tests.
The AI can help people but is **not ready to act by itself**, and the product is not ready for production.

## References

1. R. Sommer and V. Paxson, "Outside the Closed World: On Using Machine Learning for Network Intrusion
   Detection," *IEEE Symposium on Security and Privacy*, 2010.
2. D. Arp et al., "Dos and Don'ts of Machine Learning in Computer Security," *USENIX Security Symposium*, 2022.
3. S. Axelsson, "The Base-Rate Fallacy and the Difficulty of Intrusion Detection," *ACM Transactions on
   Information and System Security*, 2000.
4. L. Liu, G. Engelen, T. Lynar, D. Essam and W. Joosen, "Error Prevalence in NIDS Datasets: A Case Study on
   CIC-IDS-2017 and CSE-CIC-IDS-2018," *IEEE Conference on Communications and Network Security*, 2022.
5. J. Jung, V. Paxson, A. W. Berger and H. Balakrishnan, "Fast Portscan Detection Using Sequential
   Hypothesis Testing," *IEEE Symposium on Security and Privacy*, 2004.
6. W. W. Lo et al., "E-GraphSAGE: A Graph Neural Network Based Intrusion Detection System for IoT,"
   *IEEE/IFIP Network Operations and Management Symposium*, 2022.
7. Stratosphere. (2015). *Stratosphere Laboratory Datasets*.
   https://www.stratosphereips.org/datasets-overview
8. S. Rose, O. Borchert, S. Mitchell and S. Connelly, *Zero Trust Architecture*, NIST Special Publication
   800-207, 2020. (Used in the Zero Trust design.)
