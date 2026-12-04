# Proposal ML objectives: measured results

The approved proposal promised three things:

1. a five-model deep ensemble (CNN, LSTM, Transformer, GNN and autoencoder) combined by a learned layer;
2. **at least 95% accuracy and under 2% false positives on CIC-IDS and UNSW-NB15**;
3. firewall rules optimised by deep reinforcement learning (DRL).

This page reports what happened when each one was built and measured. Every number comes from a JSON file
under `artifacts/experiments/proposal-ml/`, and the figure is drawn from those files by
`scripts/proposal_ml_figure.py`. Seeds are fixed and listed. Nothing was chosen or tuned on a test set.

> **The benchmark results are not results for the shipped gateway.** UNSW-NB15 and CIC-IDS2017 come with
> their own published CSV features (UNSW has 42; CIC-IDS2017's CICFlowMeter has 78). The gateway reads its
> own 33 flow features (flow-v2.0), which it computes from live packets. These benchmarks show how the
> proposal's models do on the public datasets. They say nothing directly about live traffic. The shipped
> model (`artifacts/flow_model`, version `2fff253d71c0`) was not changed.

## Summary against the proposal

| Proposal target | Result | Met? |
|---|---|---|
| Five-model ensemble with a learned aggregation layer | Built and measured on both public datasets and on round 4 | **Built**. It is not better than gradient boosting or the shipped model on new tools |
| ≥ 95% accuracy, < 2% FPR on UNSW-NB15 | 75.6% attack-type accuracy, 87.1% attack/normal accuracy, **25.8% FPR** | **Missed** |
| ≥ 95% accuracy, < 2% FPR on CIC-IDS2017 | 99.57% attack-type accuracy, 99.66% attack/normal accuracy, **0.36% FPR** (block split; no official split exists) | **Met** on the published CSVs. Gradient boosting does slightly better (99.72%, 0.17%) |
| (Own data, round 4: attack/normal accuracy and FPR, own-address view) | 97.1% accuracy, 0.20% FPR (shipped model: 98.6%, 0.11%) | Met on this data, but the ensemble catches fewer never-seen tools than the shipped model |
| DRL-optimised firewall policy | Double DQN trained offline on recorded sessions | **Built, not better.** It varies widely between seeds and does not beat a simple "block after 3 alerts" rule |

Taken together, the accuracy and false positive target is **met on CIC-IDS2017 and missed on UNSW-NB15**,
so the proposal's target "on CIC-IDS and UNSW-NB15" is **not met as written**. On both public datasets,
plain gradient boosting is about as good as the five-model ensemble or better (better macro F1 on both).

## The models

All the code is in `scripts/proposal_ml_nets.py`. None of the datasets used here contains the packet
sequences that the older `ngfw/models/nets.py` networks were written for. So each network reads a flow's
feature vector instead:

| Member | What it does here |
|---|---|
| CNN | 1-D convolutions that slide along the standardised feature vector, treating it as a sequence |
| LSTM | A bidirectional LSTM over the same sequence; each step is the feature's value plus a learned embedding of which feature it is |
| Transformer | FT-Transformer style: one token per feature, plus a [CLS] token, then two self-attention layers |
| GNN | **Public sets** (no IP addresses in the CSVs): a SIGN-style GraphSAGE over a 10-nearest-neighbour graph. A row's neighbours are always drawn from a fixed bank of up to 40,000 *training* rows, so test rows never see one another or any label. **Round 4**: the project's E-GraphSAGE over the host graph (sources and destinations) |
| Autoencoder | Trained only on normal training rows. Its reconstruction error is an anomaly score, so it cannot name an attack type |
| Aggregation layer | Multinomial logistic regression (one linear layer and a softmax) over the members' log-probabilities and the autoencoder score. It is fitted on a validation part that no member trained on |

Gradient boosting uses the project's usual settings: 200 rounds, learning rate 0.08, 31 leaves, and
square-root class weights. It is trained on the same rows as the ensemble.

## Public benchmarks

`scripts/proposal_ml_benchmarks.py`. The plan, written in that script's docstring before any test row was
scored:

- **UNSW-NB15** uses the official training and testing sets. In the distributed files the names are swapped:
  `UNSW_NB15_testing-set.csv` holds the 175,341 training records and `UNSW_NB15_training-set.csv` holds the
  82,332 testing records. The loader picks each file by its row count, and the results record each file's
  SHA-256.
- **CIC-IDS2017 publishes no train/test split.** Each day's file is cut, in file order, into consecutive
  blocks of 5,000 rows. Blocks whose index mod 10 is 3, 6 or 9 form the test set (30%). This keeps
  neighbouring flows together, which a random row split would not.
- **Training rows:** at most 60,000 per class (seed 0). 20% of them, stratified, are held out for
  validation. Half of that (val-A) picks each network's best epoch. The other half (val-B) fits the
  aggregation layer and the secondary alert threshold.
- **Decision rule:** the most likely class. "Attack" means any class except normal traffic. As a secondary
  operating point, an alert threshold is set on val-B so that 1% of normal validation rows are flagged.
- **Data source:** both datasets came from Kaggle copies of the published CSVs, `mrwellsdavid/unsw-nb15` and
  `chethuhn/network-intrusion-dataset` (CIC-IDS2017 MachineLearningCVE). No personal details were entered
  anywhere. The files are in `~/Desktop/Capstone/CogniSecure-datasets/public/`.

"Precision at 1 in 1,000" is the precision we would expect if one flow in 1,000 were an attack. It is
computed from the measured detection rate and FPR.

### UNSW-NB15 (official split, seed 0)

`artifacts/experiments/proposal-ml/unsw-nb15/results.json`. Training (fit part): 140,272 rows, no class above the cap; test: 82,332 rows; 10
classes.

| Model | Accuracy (10 classes) | Macro F1 | Accuracy (attack vs normal) | Detection rate | **FPR** | Precision at 1 in 1,000 |
|---|---|---|---|---|---|---|
| **Five-model ensemble** | **75.6%** | 0.439 | 87.1% | 97.7% | **25.8%** | 0.4% |
| Gradient boosting | 72.5% | 0.517 | 84.7% | 98.7% | 32.4% | 0.3% |
| CNN | 70.1% | 0.439 | 83.2% | 99.4% | 36.7% | 0.3% |
| LSTM | 64.7% | 0.383 | 80.4% | 98.9% | 42.2% | 0.2% |
| Transformer | 68.6% | 0.452 | 81.2% | 99.8% | 41.6% | 0.2% |
| GNN | 69.7% | 0.463 | 81.7% | 99.5% | 40.2% | 0.2% |
| Autoencoder (threshold at 1% validation FPR) | – | – | 81.8% | 69.1% | 2.6% | 2.6% |

At the val-B alert threshold, set for 1% FPR on validation data, the ensemble flags 4.3% of normal test
rows, detects 89.7% of attacks, and reaches 92.4% accuracy. Gradient boosting gives 5.0%, 90.2% and 92.4%.
**On the test set, every model flags several times more normal traffic than on validation.** Validation
comes from the training set, and the test set is distributed differently.

Recall and precision for each class (ensemble / gradient boosting):

| Class | Recall | Precision |
|---|---|---|
| Normal | 74.2% / 67.6% | 96.3% / 97.6% |
| Generic | 96.4% / 97.1% | 99.8% / 99.8% |
| Exploits | 92.8% / 68.2% | 53.5% / 71.5% |
| Reconnaissance | 79.1% / 83.2% | 80.1% / 89.4% |
| Fuzzers | 49.3% / 62.2% | 27.6% / 27.1% |
| Shellcode | 66.1% / 87.3% | 27.3% / 27.2% |
| DoS | 5.7% / 38.4% | 37.7% / 34.9% |
| Backdoor | 4.6% / 23.2% | 31.0% / 4.6% |
| Worms | 11.4% / 61.4% | 38.5% / 50.9% |
| Analysis | 0.0% / 6.4% | 0.0% / 2.3% |

**Target missed.** The proposal asked for at least 95% accuracy and under 2% FPR. The best model here
reaches 75.6% attack-type accuracy, or 87.1% for attack versus normal, with a 25.8% FPR. The ensemble beats
gradient boosting on overall accuracy, but gradient boosting has the higher macro F1, so it does better
across the small classes.

**Leakage and label quality (UNSW-NB15):**

| Check | Result |
|---|---|
| Duplicate rows in the training set | 74,507 of 175,341 (42%) |
| Feature vectors with more than one label in training | 1,606, covering 30,563 rows |
| Test rows whose features also appear in training | 8,617 of 82,332; **3,663 of them carry a different label there** |
| Ensemble without those 8,617 test rows | 77.1% accuracy (10 classes), 25.5% FPR |
| Strongest single feature, chosen on val-A | `sbytes`: 68.4% test accuracy on its own (10 classes) |
| Gradient boosting without the TTL features (`sttl`, `dttl`, `ct_state_ttl`) | 72.1% accuracy (10 classes), 32.4% FPR (all features: 72.5%, 32.4%) |

Many identical feature rows carry different labels, so no model could reach 100% on this data. The
literature's TTL shortcut barely matters on the official split.

### CIC-IDS2017 (block split, seed 0)

`artifacts/experiments/proposal-ml/cic-ids2017/results.json`. Training: 1,999,834 rows before the cap;
test: 830,909 rows; 15 classes.

Training (fit part, after the cap): 214,571 rows. Test rows by class are listed below.

| Model | Accuracy (15 classes) | Macro F1 | Accuracy (attack vs normal) | Detection rate | **FPR** | Precision at 1 in 1,000 |
|---|---|---|---|---|---|---|
| **Five-model ensemble** | **99.57%** | 0.740 | 99.66% | 99.72% | **0.36%** | 21.9% |
| Gradient boosting | 99.72% | 0.786 | 99.82% | 99.76% | 0.17% | 36.9% |
| CNN | 98.12% | 0.641 | 98.25% | 99.68% | 2.12% | 4.5% |
| LSTM | 92.44% | 0.457 | 92.61% | 99.15% | 9.04% | 1.1% |
| Transformer | 98.48% | 0.657 | 98.60% | 99.83% | 1.71% | 5.5% |
| GNN | 98.29% | 0.654 | 98.38% | 99.74% | 1.96% | 4.8% |
| Autoencoder (threshold at 1% validation FPR) | – | – | 86.79% | 38.72% | 1.05% | 3.5% |

**Target met on these CSVs.** The ensemble reaches 99.57% accuracy (15 classes) and 0.36% FPR; the
learned layer cuts the FPR to about a fifth of its best member's (Transformer, 1.71%). Gradient boosting is
still slightly better on every column. Macro F1 is far lower than accuracy (0.740) because a few small
classes are mostly missed. At the val-B alert threshold (1% FPR on validation) the ensemble flags 1.12% of
normal test rows and detects 99.78% of attacks (gradient boosting: 1.00%, 99.996%).

Recall and precision for each class (ensemble / gradient boosting). Fit rows are after the cap:

| Class | Fit rows | Test rows | Recall | Precision |
|---|---|---|---|---|
| BENIGN | 48,000 | 663,172 | 99.6% / 99.8% | 99.9% / 99.9% |
| Bot | 1,301 | 340 | 98.5% / 99.7% | 26.1% / 48.2% |
| DDoS | 48,000 | 40,685 | 99.8% / 99.9% | 99.9% / 99.9% |
| DoS GoldenEye | 5,089 | 3,932 | 97.7% / 98.0% | 95.0% / 99.3% |
| DoS Hulk | 48,000 | 70,589 | 99.5% / 99.5% | 98.7% / 99.1% |
| DoS Slowhttptest | 3,828 | 714 | 99.7% / 99.9% | 55.4% / 61.7% |
| DoS slowloris | 3,328 | 1,636 | 71.7% / 75.4% | 99.7% / 97.7% |
| FTP-Patator | 4,417 | 2,417 | 100.0% / 100.0% | 99.3% / 99.8% |
| Heartbleed | **0** | 11 | 0.0% / 0.0% | – |
| Infiltration | 20 | 11 | 72.7% / 72.7% | 44.4% / 66.7% |
| PortScan | 48,000 | 45,061 | 100.0% / 100.0% | 99.9% / 100.0% |
| SSH-Patator | 3,390 | 1,659 | 98.8% / 100.0% | 97.2% / 99.8% |
| Web Attack - Brute Force | 822 | 479 | 98.7% / 74.1% | 68.1% / 67.9% |
| Web Attack - Sql Injection | 17 | **0** | – | – |
| Web Attack - XSS | 359 | 203 | 6.9% / 40.9% | 29.2% / 33.5% |

The block split put all 11 Heartbleed rows in the test set and all SQL injection rows in training, so
Heartbleed cannot be learned and SQL injection is not tested. Brute force and XSS are hard to tell apart in
these features, as the literature reports; the two models split them differently.

**Leakage and label quality (CIC-IDS2017):**

| Check | Result |
|---|---|
| Duplicate rows in training | 197,519 of 1,999,834 |
| Feature vectors with more than one label in training | 538, covering 4,631 rows |
| Test rows whose features also appear in training | 105,188 of 830,909 (12.7%); 193 of them carry a different label there |
| Ensemble without those 105,188 test rows | 99.56% accuracy (15 classes), 0.33% FPR, detection 99.61% |
| Gradient boosting without them | 99.73% accuracy, 0.14% FPR, detection 99.68% |
| Strongest single feature, chosen on val-A | `Total Length of Fwd Packets`: 76.3% test accuracy on its own (15 classes), 24.6% FPR |

Removing the test rows that also appear in training barely changes the result, so the high score is not
mainly from exact duplicates. It is still a score on CICFlowMeter CSV features from one lab week.

There are known problems with CIC-IDS2017 itself (Engelen, Rimmer and Joosen, *Troubleshooting an
Intrusion Detection Dataset: the CICIDS2017 Case Study*, IEEE SPW 2021). CICFlowMeter split and ordered
some flows wrongly, and some attack flows are mislabelled, for example "attempted" attacks that were never
carried out. Fixing these means reprocessing the original pcaps, so the published MachineLearningCVE CSVs
still contain them. Several classes are also tiny: 36 Infiltration rows, 11 Heartbleed rows and 21 SQL
injection rows. Their recall therefore rests on a handful of test rows. A high score on these CSVs is
expected in the literature, and it does not show that a model would work on live traffic.

## Five-model ensemble on CogniSecure's own data (round 4)

`scripts/proposal_ml_round4.py` → `artifacts/experiments/proposal-ml/round-4-ensemble/results.json`, seed 0.

This uses round 4's dataset (`399c35543128`, `built/round-4`) and the procedure from `scripts/ai_round4.py`:

- **Training:** `train` (capped as in round 2), 167,362 rows.
- **Select:** split by session. `r2test-01, -03, -05, -07, select-01, -03` choose each network's epoch, and
  `r2test-02, -04, -06, -08, select-02, -04` fit the aggregation layer.
- **Calibrate:** isotonic calibration on two calibrate sessions. The alert threshold is set on the other
  two, for 0.5% false alarms in each view.
- **Test:** scored once, on the ten r4test sessions and CTU-Normal-27. Eight tools in those sessions were
  never used in any training ("new tools").

The shipped model was scored on exactly the same rows.

| Model (test, own-address view) | Accuracy | FPR | Known tools (mean recall per tool) | **New tools** | Precision at 1 in 1,000 |
|---|---|---|---|---|---|
| **Shipped model (2fff253d71c0)** | 98.6% | 0.11% | 99.2% | **62.1%** | 47.0% |
| Five-model ensemble (learned layer) | 97.1% | 0.20% | 99.5% | **59.0%** | 32.8% |
| Gradient boosting (round 4's candidate) | 99.7% | 0.16% | 99.6% | 74.9% | 38.4% |

| Model | FPR, shared-address (mixed) view | New tools, mixed | FPR, no-context (cold) view | New tools, cold | CTU-Normal-27 FPR |
|---|---|---|---|---|---|
| Shipped model | 0.21% | 60.1% | 1.10% | 21.3% | 0.008% |
| Five-model ensemble | 0.21% | 57.4% | **2.14%** | 32.6% | 0.13% |
| Gradient boosting | 0.16% | 64.4% | 1.04% | 67.8% | 0.04% |

Members on their own (own-address view; each calibrated and thresholded the same way):

| Member | FPR | Known tools | New tools |
|---|---|---|---|
| CNN | 0.06% | 99.3% | 75.9% |
| LSTM | 0.56% | 97.6% | 47.1% |
| Transformer | 0.06% | 99.3% | 85.6% |
| GNN (E-GraphSAGE) | 0.41% | 100% | 89.8% |
| Autoencoder | 0.33% | 81.3% | 84.3% |

Recall for each new tool (shipped / ensemble / gradient boosting): nmap ACK 97% / 40% / 100%; nmap Xmas
96% / **0%** / 100%; slow-read 0% / 100% / 100%; medusa SSH 4% / 32% / 0%; HTTP keep-alive flood 0% / 3% /
0%. The UDP scan, UDP spray and DNS TXT tunnel are caught by all three.

**What this shows.** On CogniSecure's own data the ensemble does reach the proposal's accuracy and FPR
targets in the normal view. In the no-context view its FPR is 2.14%, just over the target. On the tools
that matter most, the ones never seen in training, **the learned aggregation layer did worse than the
shipped model and worse than gradient boosting.** It learned weights on the `select` tools, and those tools
did not represent the new ones. It dropped nmap Xmas from 96% to 0%. The aggregation layer also lost to
some of its own members: the GNN, Transformer and autoencoder each caught more new tools than the layer
that combines them. **We are not switching to the GNN or the Transformer on the strength of these numbers.**
They were seen only on the test set, and choosing that way would turn the test into training data, the
same rule rounds 2 to 4 followed. A future round could pre-register a member-level selection rule on
`select`. Round 1's finding stands: the deep ensemble is not better than simpler models on this data.

## DRL firewall policy

`scripts/proposal_ml_drl.py` → `artifacts/experiments/proposal-ml/drl/results.json`.
**Advisory only:** the gateway does not load these weights, and nothing was wired into enforcement.

- **Episodes.** Each episode is one source address in one recorded session and one view, in capture order,
  up to the first 300 flows. At every flow the state is what the gateway sees: the shipped model's class
  probabilities, its calibrated score, and the source's alert count so far.
- **Training data.** The `select` and `calibrate` sessions, which the shipped model did not train on: 172
  attacker episodes and 306 normal ones.
- **Held-out data.** The ten r4test sessions (140 attacker episodes and 212 normal ones) and CTU-Normal-27
  (5 normal sources). Each source appears twice, once in the own-address view and once in the
  shared-address view.
- **Agent and training.** The project's double DQN and reward model (`ngfw/rl/agent.py`), unchanged. It
  learns by replaying the recorded episodes: 6,000 episodes for each of seeds 0, 1 and 2.
- **"Fixed gateway policy"** is `FlowPipeline._policy_action` without an agent. With the shipped threshold
  of 0.92, it blocks at the first alert.

| Policy (held-out r4test) | Attackers blocked | Flows before block (median / 90th pct) | Attack flows let through | Normal sources blocked | Normal flows lost | CTU-27 sources blocked |
|---|---|---|---|---|---|---|
| Fixed gateway policy (= block after 1 alert) | 113 / 140 | 0 / 7.8 | 1,465 | **37 / 212** | 5,137 | 1 / 5 |
| Block after 3 alerts | 100 / 140 | 2 / 11.1 | 1,739 | 2 / 212 | 201 | 0 / 5 |
| Block after 5 alerts | 100 / 140 | 4 / 13.1 | 1,946 | 1 / 212 | 81 | 0 / 5 |
| DQN, seed 0 | 105 / 140 | 1 / 7.6 | 1,484 | 34 / 212 | 4,568 | 3 / 5 |
| DQN, seed 1 | 117 / 140 | 0 / 7.0 | 1,391 | 20 / 212 | 2,782 | 2 / 5 |
| DQN, seed 2 | 35 / 140 | 0 / 2.0 | 9,540 | 31 / 212 | 4,207 | 3 / 5 |
| DQN + gateway guard-rail, seed 0 | 105 / 140 | 1 / 8.6 | 1,593 | 8 / 212 | 1,384 | 1 / 5 |
| DQN + gateway guard-rail, seed 1 | 113 / 140 | 0 / 9.6 | 1,517 | 21 / 212 | 3,074 | 1 / 5 |
| DQN + gateway guard-rail, seed 2 | 33 / 140 | 0 / 7.0 | 10,217 | 0 / 212 | 0 | 1 / 5 |

The guard-rail is the gateway's own rule: never block a flow the detector calls benign. Rate limits on
normal traffic are in the JSON: the DQN rate-limited 239 to 680 normal flows, and no fixed policy
rate-limits any.

**What this shows.**

1. The DQN is **not reliable**. The three seeds range from 35 to 117 attackers blocked, and none of them
   beats the simple "block after 3 alerts" rule in both attackers blocked and normal sources blocked.
2. **The gateway's fixed fallback blocks too eagerly.** At the first alert it blocked 37 of the 212 normal
   source-episodes in the held-out sessions. That is a finding about the fallback policy, independent of RL.
   The live gateway's `supervised` safety mode puts each block behind an approval, which limits the damage.
   Waiting for 3 alerts cut normal sources blocked from 37 to 2, at a cost of 13 fewer attackers blocked
   and 2 flows' delay. This rule was one of the baselines written into the plan before the run. It was not
   picked by looking at the test results, but it should be confirmed on new sessions before anyone changes
   the gateway.
3. Time to block is counted in flows, not seconds: the built dataset does not keep timestamps.
4. Replaying recorded traffic cannot show how an attacker would react to being blocked or rate-limited.
   Every source has the same asset criticality, 0.4.

## How to reproduce

Run these from the repository root. The data paths are on the team's machine.

```bash
python -m scripts.proposal_ml_benchmarks --dataset unsw --data ~/Desktop/Capstone/CogniSecure-datasets/public/unsw-nb15 --out artifacts/experiments/proposal-ml/unsw-nb15
python -m scripts.proposal_ml_benchmarks --dataset cic --data ~/Desktop/Capstone/CogniSecure-datasets/public/cic-ids2017 --out artifacts/experiments/proposal-ml/cic-ids2017
python -m scripts.proposal_ml_round4 --data ~/Desktop/Capstone/CogniSecure-datasets/built/round-4 --current artifacts/flow_model --out artifacts/experiments/proposal-ml/round-4-ensemble
python -m scripts.proposal_ml_drl --data ~/Desktop/Capstone/CogniSecure-datasets/built/round-4 --model artifacts/flow_model --out artifacts/experiments/proposal-ml/drl
python -m scripts.proposal_ml_figure --out ~/Desktop/Capstone/Submission_Drafts/figures/fig_benchmarks.png
```

**Run times.** These ran on a shared 8-core Mac (Python 3.13, torch on CPU) while other jobs were running,
so the timings are not benchmarks. UNSW-NB15 took 58 minutes, CIC-IDS2017 about 5 hours and round 4 35 minutes. The
CIC-IDS2017 run saved every model's results and then crashed in the last step, the single-feature probe (its
30,000-row sample held one row of one class, which boosting's built-in early stopping cannot split). That
probe was rerun with `--resume`, which reuses the saved model results unchanged, recomputes the same split
and leakage check, and runs only the probes; for CIC-IDS2017 the probe's early stopping is off (recorded in
the JSON). UNSW-NB15's probe is unaffected. **Only seed 0 was
run for the ensembles,** so there is no spread across seeds for those numbers. The DRL ran seeds 0 to 2.
