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

## Encrypted traffic (planned before any of its test data was recorded)

**Why.** The proposal promised a module that classifies TLS 1.3 and QUIC flows **without decryption**,
from handshake fields, certificate-independent metadata and packet timing. Until now only flow sizes and
times existed. This experiment measures the new module ([ENCRYPTED_TRAFFIC.md](ENCRYPTED_TRAFFIC.md)):
`ngfw/dataplane/tls_meta.py` reads the clear-text handshake, and `ngfw/models/encrypted.py` judges it. It
is separate from the flow model, which does not change, and **it never blocks anything.**

**Questions.** (E1) How many encrypted attack flows does the module flag, per tool? (E2) How many normal
encrypted flows does it flag, in the lab and in the CTU captures? (E3) What precision would that give if
1 flow in 1,000 were an attack?

**What counts as an encrypted flow.** A flow whose first client packets hold a TLS ClientHello (any port),
or a UDP flow whose client sends a QUIC long-header packet with a known version. Flows to port 443 with
no visible handshake (the capture joined them partway) are counted and left out.

**Data** (each capture belongs to one split; sessions are 180 s, recorded one at a time)

| Split | Captures | Used for |
|---|---|---|
| `train` | `enc-train-01`..`06` (seeds 61001-61006, **normal traffic only**), and CTU-Normal-20 before 70% of its duration | Fitting the anomaly model; the fingerprint baseline |
| `calibrate` | `enc-cal-01`, `02` (61101, 61102, normal only), and the last 30% of CTU-Normal-20 | The anomaly threshold; the fingerprint baseline |
| `trial` | `enc-trial-01`, `02` (69001, 69002) | Only checking that each tool runs (exit code, packets). **Never scored**, and no detector is run on them |
| `test` | `enc-test-01`..`08` (62001-62008), three attack tools each, with normal users | Reported once |
| `external_test` | CTU-Normal-27 | False alarms only |

- The fingerprint baseline is everything the network did normally before the test: `train`, `calibrate`
  and all of CTU-Normal-20. It is frozen after that.
- No model sees an attack before the test. Every detector is fitted, or set by hand, on normal traffic only.
- CTU-Normal-27 was scored in rounds 1-4 for the **flow** model, so it is not unseen data. Its encrypted
  metadata has not been analysed: only the number of TLS and QUIC flows in it was counted, to check that
  the parser read it.
- `enc-*` sessions keep 1,600 bytes of each packet (earlier rounds kept 256, which cuts most
  ClientHellos). Live capture does the same with `NGFW_ENCRYPTED_META=1`.
- In `enc-*` sessions normal users also upload over HTTPS (half of their uploads), so that not every
  encrypted upload is data theft. Normal activity is otherwise as in round 4.

**Attack tools** (all new; each runs for about 150 s, from the isolated lab's attacker namespace)

| Tool | Label | What it does |
|---|---|---|
| `tls_beacon_py` | `ENC_C2` | Python `ssl` client: a small HTTPS request every 3, 5, 8 or 12 s, with 0, 10% or 30% random jitter |
| `tls_beacon_curl` | `ENC_C2` | The same with **curl, the program normal users use**, so its fingerprint is normal |
| `quic_beacon` | `ENC_C2` | The same over QUIC with aioquic, the normal users' QUIC client |
| `https_exfil_curl` | `ENC_EXFIL` | curl uploads of 0.5-3 MB, 8-30 MB in all, at irregular times (1-12 s apart) |
| `tls_exfil_slow_py` | `ENC_EXFIL` | Python `ssl`: "low and slow" uploads of 20-120 KB every 0.5-4 s |
| `tls_scan_nmap` | `ENC_TOOL` | `nmap --script ssl-enum-ciphers,ssl-cert`: a TLS scanner with many unusual handshakes |
| `py_tls_legacy` | `ENC_TOOL` | Python `ssl` limited to TLS 1.2 and three ciphers, connecting at random times |

Each test session runs three of them side by side: `enc-test-0i` uses tools `3i-3`, `3i-2` and `3i-1`
(counting from 0, modulo 7) in the order above, so each tool runs three or four times.
`quic_beacon` and `tls_scan_nmap` cannot choose their source address, so they never meet in a session.

**Stated in advance:** the fingerprint detector *cannot* catch `tls_beacon_curl`, `quic_beacon` or
`https_exfil_curl`, because they use the normal users' own programs. Only timing and volume can.

**Detectors** (constants in `ngfw/models/encrypted.py`, fixed by the commit that adds this section)

1. *Fingerprint.* JA4-style hash of a complete ClientHello; for QUIC, version, connection-ID lengths and
   the first Initial size (to 50 bytes). Flags `new_network` (never seen in the baseline) and
   `new_client` (never seen from this address, if the address has at least 20 baseline flows).
2. *Beacon.* Per client, server, port and protocol, over the last 600 s: at least 8 connections, a median
   gap between connection starts of 2 s to 1 hour, and a median absolute deviation of the gaps at most
   0.25 of the median. Flows are taken in order of start time.
3. *Volume.* Per client and server, over the last 300 s: at least 5 MB sent, and at least 3 times what
   came back.
4. *Anomaly model.* Isolation Forest (300 trees, 512 samples, seed 0) on 29 fields: payload bytes,
   packets, duration and gaps in each direction, handshake fields (TLS 1.3, cipher and extension counts,
   ALPN, server-name length, session-ID length, key shares, handshake time) and the first 8 packet sizes.
   Fitted on `train`. Threshold: the lowest score that flags at most 0.1% of `calibrate` flows.

A flow is **anomalous** if any detector fires. Its advisory category is C2 (beacon), EXFILTRATION
(volume, or the anomaly model with more than 80% of bytes sent by the client), UNKNOWN_CLIENT
(fingerprint) or ANOMALOUS, in that order.

**Views.** `separate`: each attack has its own address. `shared`: each attacker address is given to a
normal user of the same IP version, as on a compromised computer (as round 2's mixed view); this changes
which baseline and which beacon series a flow is judged against. For CTU-Normal-27, also a `warm-up`
view: its first 25% (by time) joins the fingerprint baseline and only the rest is scored.

**Reported, whatever they show**

- For each tool, label and detector, and combined: share of attack flows flagged (recall), with Wilson
  95% intervals; the mean over tools; whether each run was caught (any flow flagged) and how many
  seconds after it started; and whether the category matched the label.
- False alarms (normal flows flagged), per detector and combined, with Wilson intervals, on: the normal
  flows of the test sessions, CTU-Normal-27 (both views), and both pooled. `train`, `calibrate` and
  CTU-Normal-20 are reported as in-sample results only.
- Precision if 1 flow in 1,000 were an attack: `0.001 R / (0.001 R + 0.999 F)`, with combined recall R
  (mean over tools, and pooled over flows) and each false-alarm rate F.
- The parser's JA4 and JA3, compared with Wireshark 4.4's on every ClientHello in the captures used.

**Rules.** Before the test sessions are recorded, the constants may be changed **only** because of
`train`, `calibrate` or CTU-Normal-20 (all normal), and each change is listed below with its reason.
Once a test session exists, nothing is changed to improve a score; a bug in the *experiment* is fixed, all
is rerun, and that is listed too. A test session whose tcpdump drops packets, or where a tool fails to
run, is recorded again with the same seed before anything is scored, and this is reported. AI blocking
stays off, and no existing threshold or rule changes.

**Known limits, stated in advance.** The lab has very few TLS clients (curl, Python, aioquic, nmap), so
"new fingerprint" is far easier there than on a real network with many browsers and updates. The CTU
captures are from 2017: TLS 1.2 and Google QUIC, no TLS 1.3, no ECH, and no attacks. One normal network
and one CTU host cannot stand for other networks. Beacons with more than about 25% jitter, or fewer than
8 connections in 10 minutes, are outside what the beacon detector is built to see.

**Changes to the encrypted-traffic plan**

1. **Before any test or trial session existed:** normal sessions recorded at 1,600 bytes per packet
   dropped packets (3 to 20% in four of eight), also when recorded one at a time. Following the rule,
   they were recorded again with the same seeds. `enc-*` sessions now capture to memory inside the
   container with a 128 MB buffer, and are copied out at the end. The dropped recordings are kept outside
   the dataset and never used.
2. **Before any test or trial session existed:** the first parse of CTU-Normal-20 counted 3,784 "QUIC"
   flows. They were DNS and other UDP packets whose first bit happens to be set: CTU-Normal-20 has no UDP
   port 443 at all. A packet now counts as QUIC only with a known QUIC version (`known_quic_version`).
3. **Development check, before any test or trial session existed** (normal data only, as allowed above):
   with the constants as committed and the sessions then free of drops (`enc-train-01`, `03`, `06` and both
   `calibrate` sessions), 1 of 1,661 `train` flows (anomaly model), 8 of 1,312 `calibrate`
   flows (6 beacon, 2 anomaly model) and 0 of 2,428 CTU-Normal-20 flows were flagged. The 6 beacon
   alarms are one normal user who reached one server 12 times at fairly regular gaps. **No constant was
   changed**; a stricter beacon rule would have been tuned to this sample.
4. **Before any trial or test session existed:** Docker Desktop hung (from about 16:38 IST on 3 December)
   and was restarted. The first trial run failed at `docker build`, before any packet was recorded. The
   image was rebuilt from this branch after the restart and its `generate.py` was checked to be identical
   to the committed file. No recorded session was affected.
5. **After the test (experiment bug, not a detector change):** the evaluation script paired the
   `shared` view's recall with the `separate` view's false alarms in its headline. Each view now uses its
   own false alarms; the evaluation was rerun, and no other number changed. The first run is not kept.
6. **After the test (diagnostics only, nothing changed):** (a) 28% of normal TLS connections and 62% of
   `tls_beacon_curl`'s had their ClientHello segments arrive out of order, so the parser (which joins
   segments in arrival order) gave them no metadata and they were not scored
   (`artifacts/experiments/encrypted/handshake-order.json`). (b) Recall without the fingerprint detector
   (`without-fingerprint.json`). (c) The parser keeps at most 64 cipher suites, so 3 nmap hellos with 71
   have wrong fingerprints. All are reported in [ENCRYPTED_TRAFFIC.md](ENCRYPTED_TRAFFIC.md) and left
   unfixed, because they were found on test data.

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
