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

## Round 2 (planned after round 1, and before any new data was recorded)

**Why.** Round 1 followed the plan above. Its test scores were almost perfect, so further checks were
designed *after* those scores were seen (`scripts/ai_exploratory.py`). They found that:

- In the lab, every attacker's address sends only attack traffic. With each attacker sharing an address
  with a normal user, as on a compromised computer, **recall fell to 0% for hydra and the hex DNS tunnel,
  and 4.5% for hping's UDP flood.** The model had mainly learned that busy addresses with varied activity are safe.
- In a small sample of 78, the model flagged 32% of normal flows from addresses with no recent activity.

The round 1 `test` sessions have now been studied, **so they are not used in round 2 at all.**

**What changes**

- *More realistic training.* The `train`, `select` and `calibrate` captures also get a **mixed** view
  (attackers share normal users' addresses) and a **cold** view (a random 10% of flows without context).
  Only the context features change. CTU-Normal-20 gets the cold view only. The limit of 600 flows
  applies to each tool, session and view.
- *Test data.* **Eight new lab sessions**, recorded after this plan is committed, with new seeds and the
  same tools, including the six held-out ones. They are tested in all three views.
- *Models.* Logistic regression, gradient boosting and random forest. The deep models and the ensemble
  did not beat simple models in round 1, so they are left out. Random forest is limited to a depth of
  16, which keeps the saved model small.
- *Choosing the model.* As before, but recall is averaged over every pair of view and tool. The threshold
  allows 1% false alarms over normal flows from **all** views of `select`, and must be at most 2% in each
  view. Then use the simplest model within 0.01 of the best (seed 0; seeds 1 and 2 are reported).
- *Calibration and alert threshold.* As before, using all views. The threshold is the lowest score
  that flags at most 0.5% of normal flows in **each** view.
- `external_test` is CTU-Normal-27 again, in the normal and cold views. **It was already scored once in
  round 1.** It was not used to choose anything, and these changes were made because of lab results, but
  it is no longer completely unseen.

**What round 2 still cannot show.** The mixed view combines recorded traffic only when calculating context.
It does not include the effects of one real computer doing both things. Normal and attack traffic still
come from different programs, and the new sessions come from the same lab.

Round 1's results and exploratory checks are kept in `artifacts/experiments/round-1`. **The round 1 model
is not shipped.** The same requirements for AI blocking apply.

## Round 3 (planned before any of its test data was recorded)

**Why.** Round 2's choice of model used attack tools that were also in training. The model it chose was not
the best one for new tools. Round 1 and 2 test sessions have now been studied, **so in round 3 they are
only used for development.** They can never be test data again.

**Data** (each capture belongs to one split)

| Split | Sessions | Attack tools allowed |
|---|---|---|
| `train` | `train-*`, round 1 `test-*`, CTU-Normal-20 (normal only) | The 9 known tools, `nping_syn_flood`, `slowloris` |
| `select` | `select-*`, round 2 `r2test-*` | Those, and four tools that are **not in training**: `py_random_scan`, `py_conn_flood`, `ssh_client_bruteforce`, `dns_tunnel_hex` |
| `calibrate` | `calibrate-*` | The 9 known tools |
| `test` | **Ten new sessions** (`r3test-*`), with new seeds, recorded after this plan is committed | 3 known tools in each session, and **7 tools that have never been recorded for any split**: `nc_scan`, `nmap_fin`, `nping_udp_flood`, `curl_http_flood`, `py_slow_post`, `paramiko_bruteforce`, `dns_tunnel_b64` |
| `external_test` | CTU-Normal-27 (normal only) | None |

- Flows of a tool that a split does not allow are left out and counted. They still count as context,
  as they would when live.
- The new sessions also include normal activity that was not used before: **idle connections that wait
  for an answer** (similar to Slowloris) and **bursts of short, successful SSH commands** (similar to
  password guessing). These are normal traffic, and flagging them counts as a false alarm.
- To check that the new tools work, they were run in short trial sessions. Those are discarded and never scored.
- **CTU-Normal-27 has been scored in both earlier rounds. It is not unseen data**, and one capture cannot
  represent other networks. UNSW-NB15 is not used, because its fields cannot produce this model's inputs.
- Views (normal, mixed and cold), features, weights and the limit of 600 flows are as in round 2.

**Choosing the model.** The same three models. For each, the threshold on `select` is set as in round 2.
Mean recall over every pair of view and tool is worked out separately for tools that are and are not in
training. **The score is the average of those two numbers.** Choose the simplest model within 0.01 of the
best (seed 0; seeds 1 and 2 are reported). It is not trained again afterwards. Five-fold cross-validation
on `train`, split by session, is reported but not used to choose.

**Calibration and alert threshold.** As in round 2.

**Testing.** The chosen model and the shipped model (`2fff253d71c0`) are each scored once, on the same
test data, with their own fixed thresholds. Per-class and per-tool results, confusion matrices, intervals,
calibration error, duplicates and drift (PSI) are reported, whatever they show. Any test session that fails or drops packets
is recorded again with the same seed, before anything is scored, and is reported.

**Replacing the shipped model.** Only if **all** of these are true:

1. With a shared address, mean recall for the 7 new tools is at least 5 percentage points higher.
2. With a shared address, mean recall for known tools is at most 2 points lower.
3. False alarms are at most 1% in every test view.
4. On CTU-Normal-27 (normal view), the upper end of the 95% interval for false alarms is at most 0.1%.

Otherwise the shipped model stays. If it is replaced, this comparison helped choose the model, so the
winner's results may be slightly optimistic. **AI blocking stays off in either case** (`NGFW_ML_ENFORCE=0`).

**Rules.** The rules are also replayed on the new sessions. FIN-scan, Slowloris and ICMP rules were added
*after* the earlier sessions were studied. The FIN-scan rule was also added after a trial run of `nmap_fin` showed
that nothing detected it, **so its result on that tool is a regression check, not a test of an unseen attack.**

## Round 4 (planned before any of its test data was recorded)

**Why.** After round 3, rules were added for what it showed they missed: a UDP flood inside one flow,
many connections to one server, slow requests (Slow POST, Slowloris), a lower alert tier for password
guessing, and a lower DNS-tunnel count. Their numbers were chosen on rounds 1-3, **which are all
studied now**, so their scores there are development results only. Round 4 measures them, and a
model trained on more tools, on eight tools that have never been recorded.

**Data**

| Split | Sessions | Attack tools allowed |
|---|---|---|
| `train` | `train-*`, round 1 `test-*`, round 3 `r3test-*`, CTU-Normal-20 (normal only) | The 9 known tools, `nping_syn_flood`, `slowloris`, and round 3's seven new tools |
| `select` | `select-*`, round 2 `r2test-*` | Those, and `py_random_scan`, `py_conn_flood`, `ssh_client_bruteforce`, `dns_tunnel_hex` |
| `calibrate` | `calibrate-*` | The 9 known tools |
| `test` | **Ten new sessions** (`r4test-*`, seeds 44001-44010), recorded after this plan is committed | 3 known tools each, and four of **eight tools never recorded for any split**: `nmap_xmas`, `nmap_ack`, `py_udp_scan`, `py_udp_spray`, `http_keepalive_flood`, `py_slow_read`, `medusa_ssh`, `dns_tunnel_txt`. Each new tool runs in five sessions |
| `external_test` | CTU-Normal-27 (normal only, **not unseen**) | None |

- Two short trial sessions (`r4trial-*`) only check that each new tool runs (exit code and packets).
  They are never scored, and no rule or model is run on them.
- Normal activity is as in round 3, including idle connections and bursts of short SSH commands.
- The plan, tools and code are fixed by the commit that adds this section. A failed or dropping session
  is recorded again with the same seed before anything is scored.

**Model.** Exactly round 3's procedure (`scripts/ai_round4.py`, which runs round 3's code with these
splits): the same three model kinds, choice on `select`, calibration and threshold on `calibrate`, then
one test of the chosen model and the shipped one (`2fff253d71c0`) on the same data. The model is
replaced only if all four of round 3's conditions hold, with the eight round 4 tools as the new tools.

**Rules.** The rules in the commit that adds this section are replayed once on the new sessions
(`scripts/replay_rules.py`), with no change afterwards. Reported: attack runs caught by each rule, and
every normal source that any rule alerted on, rate-limited or blocked.

**Run-level result.** For each attack run (one tool from its own address): caught by the rules (any
decision on that source), caught by the model (at least 5 of its flows alert, or all of them if it has
fewer), and caught by either. Flow-level results stay the main AI measure.

**Reported whatever they show,** including any tool at 0% and any normal source affected. AI blocking
stays off (`NGFW_ML_ENFORCE=0`) whatever the result.

## Round 5 (planned before any of its test data was recorded)

**Why.** Round 4's rules missed three kinds of attack: a flood inside a few kept-alive TCP connections
(`http_keepalive_flood`, 0/5), the nmap ACK scan (0/5), and a DNS tunnel that keeps one source port
(`dns_tunnel_txt`, 0/5, because a flow reported only its first name). Rules for them were designed on
rounds 1-4, **which are all studied now** (`r4test-*` included), so their scores there are development
results only. Round 5 measures them on tools that have never been recorded.

**What changed in the rules** (this commit; limits chosen with `scripts/rule_maxima.py` on studied data,
saved in `artifacts/experiments/round-5/design-*`):

| Gap | Rule | Limit | Largest normal value (rounds 1-4 lab, CTU-20 and 27) | Round 4 attack values |
|---|---|---|---|---|
| Kept-alive flood | `REQUEST_FLOOD`: a connection is busy with at least 25 requests (the client sending data after the server has) at 6 or more a second. Alert on 3 busy connections from one source to one service in 60 s, or one busy connection with 300 requests | 25 requests, 6 a second, 3 connections | Lab: 12 requests on one connection. CTU: 143 requests at 2.5 a second; with 20 or more requests, at most 4.9 a second. **No busy connection at all** | 30-96 requests a connection, 8.3-4,700 a second |
| ACK scan | `ACK_SCAN`: distinct targets where a source's first packet (no handshake, no data) got only a reset back, in one 5-second sensor report | 15 | **0** | 141-300 (nmap FIN and Xmas scans also reach 81-335) |
| DNS tunnel on one port | `DNS_TUNNEL` now counts every distinct name a flow carries (up to 256 a flow), each at its own time. Limit unchanged | 30 names in 60 s | Lab 0, CTU 12 | 96-178 |

- `REQUEST_FLOOD` alerts only by default (`NGFW_PROT_REQUEST_FLOOD_ACTION`), because an API client with a
  busy connection pool can look the same. `ACK_SCAN` only alerts, as for FIN and Xmas scans: the
  source of such packets is easy to fake. The DNS rule alerts only, as before.
- Replayed on all 56 sessions of rounds 1-4 and both CTU captures, the new rules affect **no** normal
  source (0 of 2,240) and make **no** decision on the CTU captures, and catch every round 4 run of the
  three tools (development result, `design-replay-*`).
- New inputs from the sensor: `turns` and `dns_queries` for each flow, and a `reset_probes`
  observation. Model features are unchanged.

**Data**

| Split | Sessions | Attack tools |
|---|---|---|
| `test` | **Ten new sessions** (`r5test-01` to `-10`, seeds 55001-55010, 70 s), recorded after this plan is committed | 2 known tools each, and 5 of **12 tools never recorded for any split** (each 4 or 5 times) |

The 12 new tools (`NEW_IN_ROUND_5` in `scripts/traffic_sessions.py`, commands in `lab/traffic/generate.py`):

| Group | Tools |
|---|---|
| Kept-alive flood | `ab_keepalive_flood` (ApacheBench `-k`, one request at a time on 2-8 connections), `py_tls_keepalive_flood` (HTTPS, one request at a time on 2-6 connections), `curl_keepalive_flood` (curl reusing 3-8 connections) |
| ACK scan | `hping_ack_scan` (hping3 `--scan -A`), `nping_ack_scan`, `nmap_maimon` (FIN/ACK probes, which no earlier tool sent) |
| DNS tunnel on one port | `dns_tunnel_oneport_slow` (about one query a second, A/AAAA/TXT), `dig_tunnel_fixed_port` (a new `dig` process for each query, all from one source port), `dns_tunnel_oneport_mx` (hex in 63-character labels, MX/CNAME/NULL) |
| Other | `nmap_null`, `hping_icmp_flood`, `py_tls_conn_flood` (many short TLS handshakes) |

- **Expected weak points, stated now:** one request at a time per connection is limited by the round
  trip, so over the lab's slowest paths (up to 240 ms) a kept-alive flood can stay under 6 requests a
  second per connection and will then be missed; a flood that keeps its connections open past the end of
  the session is judged only when they close. `dns_tunnel_oneport_slow` is close to the 30-name limit
  if its queries slow down.
- **New normal activity** that resembles the attacks, in every round 5 session: `page_keepalive` (a
  browser-like load of 20-150 resources from one server over 4-6 kept-alive connections) and
  `dns_oneport` (10-40 ordinary lookups from one source port), as well as rounds 3-4's idle
  connections and bursts of short SSH commands. Flagging any of these counts as a false alarm.
- Three short trial sessions (`r5trial-*`, seeds 59001-59003, kept outside `lab-v2`) only check that
  each new tool runs: exit code and packets sent from its address (`traffic_sessions.py --check`). No
  rule or model is run on them. A tool that fails there may be fixed before the test sessions are
  recorded, and the fix is listed below.
- A failed or dropping test session is recorded again with the same seed before anything is scored.

**Rules.** Replayed **once** on the new sessions (`scripts/replay_rules.py`): the rules before (commit
`282fd5a`, the same rule code as round 4's `ff8eb46`) and the rules of the commit that adds this section.
No change afterwards. Reported per tool: attack runs caught (any decision on the attacker's address),
and every normal source that any rule alerted on, rate-limited or blocked.

**Model.** No training and no choice in round 5. The shipped model (`2fff253d71c0`) is scored once on
the new sessions (`scripts/ai_round5.py`), in the view where each attacker has its own address: recall
per tool, false alarms on normal flows, and runs detected (at least 5 alerting flows, or all if fewer).

**Main result** (per gap and for the other tools): runs caught by the rules before and after, by the
model, and by rules or model. Reported whatever it shows, including any tool at 0% and any normal source
affected. AI blocking stays off (`NGFW_ML_ENFORCE=0`) whatever the result.

**Changes to the round 5 plan after this commit** (each before any test session was recorded):

1. The trial sessions showed two tools running into the 40-second limit of the session (they were
   stopped, exit code missing, but sent traffic): `ab_keepalive_flood` now also stops itself after 30 s
   (`-t 30`, placed before `-n` so the request count still applies), and `dns_tunnel_oneport_slow` after
   35 s. Nothing else changed. The trial was checked only for exit codes and packet counts; no rule or
   model was run on it. `r5trial-01` was recorded again with the same seed; the first copy is kept in
   `lab-r5-trial/first-run/`.
2. *After the test sessions were recorded and the rules replayed, before the model was scored:* the
   model's dataset build stopped, because `hping_icmp_flood` produces no flows (the flow tracker reads only
   TCP and UDP; ICMP is judged by the ICMP rule). `scripts/ai_round5.py` now leaves ICMP-only tools out
   of the model's dataset, and counts their runs as **not detected** by the model. A fault in the
   experiment code, not a change to any rule, limit or model.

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
