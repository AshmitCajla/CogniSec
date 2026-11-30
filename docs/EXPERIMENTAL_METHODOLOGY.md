# Experimental methodology

**This plan was committed before any test result was produced.** The Git history shows the order. If
the plan changes later, the change and the reason are listed at the end.

## Questions

1. Why did the v1.2.0 model flag normal connections?
2. On real packets, which model detects attacks best at a low false-alarm rate? Does the five-part deep
   ensemble beat simple models?
3. Does detection carry over to attack tools, sessions and a network that were not used in training?
4. Is the evidence strong enough to let the AI block traffic by itself?

## Data

| Split | Source | Used for |
|---|---|---|
| `train` | 12 lab sessions and CTU-Normal-20 (real, normal) | Fitting |
| `select` | 4 other lab sessions | Early stopping, and choosing the model |
| `calibrate` | 4 other lab sessions | Two sessions for calibration, two others for the alert threshold |
| `test` | 8 other lab sessions, including 6 attack tools that are used nowhere else | Reported once |
| `external_test` | CTU-Normal-27 (real, normal) | Reported once, for false alarms only |

Whole captures are split, never single flows. [DATASET_METHODOLOGY.md](DATASET_METHODOLOGY.md) covers
labels, duplicates and features.

**Known confounds, stated in advance**

- CTU-Normal-20 and 27 come from the same lab, month and kind of activity. They use different computers
  and operating systems. So CTU-Normal-27 is an unseen capture, **not** a fully independent network. All
  training attacks come from our lab, so a model could also learn "looks like a CTU capture" as a sign of normal
  traffic. To measure this, the models are also trained **on lab data alone** and tested on both CTU captures.
- Both CTU captures show one computer browsing the web in 2017. They cannot represent an office, servers,
  IoT devices, phones or modern traffic such as HTTP/3.
- CTU captures contain no attacks, so they give a false-alarm rate and no detection rate.
- The lab has simulated users, and real tools on fast virtual links with added delay and loss.

## Models

Logistic regression, random forest, histogram gradient boosting, a small neural network (MLP), CNN, LSTM,
Transformer, E-GraphSAGE, an autoencoder trained on normal traffic only, and the original design: a
stacked ensemble of the CNN, LSTM, Transformer, GNN and autoencoder. The ensemble's stacking model is
fitted on `select`, so its `select` score is too optimistic. That bias favours the ensemble.

All get the same features. The CNN, LSTM and Transformer also get the first 32 packets' sizes and times.
**Packet sizes include headers, which can reveal the attack tool, so this helps those models on known
tools.** Models that depend on randomness are trained with seeds 0, 1 and 2, and results show the mean
and range. In training only, each tool in each session is limited to 600 flows, so floods do not dominate.

The **v1.2.0 model** is tested on the same flows, without retraining.

## Rules for decisions

1. **Choosing a model (`select` only).** For each model, find the threshold that gives a 1% false-alarm
   rate on `select`. Then average recall *over attack tools*, so a flood with thousands of flows counts no
   more than a brute-force attack with twenty. Take the **simplest** model within 0.01 of the best mean
   score. From simplest to most complex: logistic regression, gradient boosting, random forest, MLP, CNN,
   LSTM, Transformer, GNN, ensemble. The autoencoder is reported but cannot be chosen, because it
   cannot name an attack.
2. **Calibration.** Isotonic regression on the first two `calibrate` sessions. The shipped model uses seed 0.
3. **Alert threshold.** The lowest score that flags at most 0.5% of normal flows in the other two
   `calibrate` sessions.
4. **Test.** Evaluated after steps 1–3 are fixed. Nothing is changed afterwards to improve a score. If the
   test shows a bug in the *experiment*, it is fixed, everything is rerun, and this is recorded below.

## Requirements before the AI may block by itself

**All** must be met. Missing evidence means "no".

| # | Requirement |
|---|---|
| 1 | False alarms at most 0.1% of flows on **every** external normal capture, counting the upper end of the 95% interval |
| 2 | At least three external normal captures from at least two independent networks, including one from the network being protected |
| 3 | Recall of at least 90% for every attack tool, including tools not used in training |
| 4 | Precision of at least 90% when 1 flow in 1,000 is an attack |
| 5 | A shadow-mode trial of at least 14 days on the protected network, reviewed by an analyst |

This experiment has only two external captures and no trial, so **it cannot meet requirements 2 and 5,
whatever the model scores.** AI blocking therefore stays off by default.

## Measurements

- Accuracy, precision, recall, F1, false-positive and false-negative rates, ROC-AUC, PR-AUC, per-class
  results and a confusion matrix.
- Recall for each attack tool, with known and held-out tools shown separately.
- 95% intervals from resampling **whole sessions** (2,000 times). Flows in a session are related, so
  resampling single flows would make the results look more certain than they are. With 8 test sessions,
  these intervals are still rough. `external_test` is one capture, so it has no session interval. Its
  Wilson interval treats flows as independent, so the real uncertainty is larger.
- Expected calibration error before and after calibration.
- Precision at realistic attack rates (1 in 100 and 1 in 1,000 flows). Precision in a lab where a large
  share of flows are attacks says little about real use.
- Results with and without test rows that are identical to a training row.
- Ablations: without context, outcome or timing features, with context alone, and the ensemble without
  each part.
- Simple evasion tests: more padding, slower attacks, and spreading the attack over more sources. These
  change feature values directly, so they are **not** real attacks and do not prove robustness.
- Time per flow, throughput and memory.

## Reproducing

See [REPRODUCIBILITY_GUIDE.md](REPRODUCIBILITY_GUIDE.md). Random seeds are fixed. Lab traffic depends on
timing, so new recordings are similar but not identical. Training from the saved dataset is repeatable,
apart from small floating-point differences between processors.

## Changes to this plan

1. **Before any dataset or result existed:** the first recording was stopped after 9 of 28 sessions and
   discarded. Normal iperf3 media streams had failed 34 of 41 times, because the server replied from a
   different address. Other UDP servers could reply the same way, which would split one conversation
   into two one-way flows. Clients now use the address that replies, a simple two-way stream replaces
   iperf3, and the dataset build stops if too much normal UDP traffic goes unanswered.
2. **Before any dataset or result existed:** a `.gitignore` pattern had left `ngfw/data/features.py` and
   `ngfw/data/capture_dataset.py` out of the first two commits of this plan (`94bd9c9` and `ff54fe0`). They
   were added in the next commit, before the first session of the new recording finished. The plan's
   text and the experiment script were in the first commit.
