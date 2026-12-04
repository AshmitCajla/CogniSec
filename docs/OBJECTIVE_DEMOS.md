# Objective demonstrations: federated learning, Zero Trust, encrypted traffic

The approved proposal promised federated learning across at least three nodes, a Zero Trust engine with
behaviour analytics (UEBA), and analysis of encrypted TLS/QUIC traffic. The delivered product does not
include all of them. This document runs the code that does exist, on our own lab sessions and through the
real API, and reports what it measured. Every number below comes from a result file in
`artifacts/experiments/objectives/`. Nothing here changes the shipped model, the detection rules or the
enforcement settings, and AI enforcement stays off.

These are **prototype demonstrations**. None of them shows production readiness.

## Objective status

For Section 5.7 of the report.

| Proposal objective | What exists | What was measured here | Status |
|---|---|---|---|
| Federated learning across at least three nodes | Research code (`ngfw/federated/`): FedAvg, pairwise-mask secure aggregation, robust aggregation. Not part of the running product | Three clients holding different lab sessions, 3 seeds, round 4 test: federated (FedAvg + secure aggregation) 96.8% known / 66.1% new-tool recall, 0.12% false alarms (normal view), vs centralised 96.1% / 46.1% / 0.07% and local-only new-tool recall 39.0–64.7%. Local-only sites without CTU data had 32–44% false alarms on CTU-Normal-27; federated 0.24%. Masks cancel (sum error 7e-15). One malicious client cut FedAvg's known-tool recall to 47.1%; robust aggregation kept 96.6% | **PROTOTYPED** (offline, in one process). **Not in the product** |
| Zero Trust engine with UEBA | Policy decision point, UEBA risk score, micro-segmentation, just-in-time and just-enough access, continuous verification, all behind the real API. **No identity provider**, no proxy in front of applications | Through the real API: the same request went ALLOW → STEP_UP as failed logins raised risk from 10 to 45, and ALLOW → STEP_UP when UEBA scored an abnormal flow (risk 0 → 56.8); on a critical resource ALLOW → DENY at risk 45, and continuous verification revoked the live session; an action outside the allowed verbs was refused; requests from segments not allowed to reach the resource were refused; a one-minute JIT grant allowed access and then expired. All 16 decisions are in the hash-chained audit log, which verified | **PARTIAL**: decision engine **DEMONSTRATED**; identity, MFA and the risk feed are **NOT IMPLEMENTED** |
| Analysis of encrypted TLS/QUIC traffic | Flow-metadata features only (sizes, counts, timing, flags, outcome, per-source context). A TLS ClientHello parser exists in the offline PCAP tool, for investigation only. **No TLS/QUIC handshake analysis** in detection | Shipped model, unseen lab sessions: 0 false alarms on 12,048 normal TLS, QUIC and SSH flows (95% upper bound 0.032%) and 0 on 9,325 real TLS flows in CTU-Normal-27. Attacks on encrypted services: 89.1% of flows flagged overall, but per tool it ranges from 100% (hydra) to 0% (ssh client loop) | **PARTIAL**: metadata-only detection **MEASURED**; handshake analysis **NOT IMPLEMENTED** |

## 1. Federated learning

### What was run

```bash
python -m scripts.objective_federated --data ~/Desktop/Capstone/CogniSecure-datasets/built/round-4 \
    --out artifacts/experiments/objectives/federated.json
```

* **Data.** The round 4 dataset (`399c35543128`, the same files as
  [AI_EXPERIMENTS](AI_EXPERIMENTS.md) round 4), capped per tool exactly as round 4 did. The training
  split is divided by session into three clients, so each one holds different lab sessions and saw a
  different set of attack tools:

| Site | Sessions | Training flows | Attack tools |
|---|---|---|---|
| site-A | train-01 … train-12 (12) | 60,091 | ab_http_flood, dns_tunnel_b32, hping_syn_flood, hping_udp_flood, hydra_ssh, nmap_connect, nmap_slow, nmap_syn, nmap_udp |
| site-B | test-01 … test-08 and CTU-Normal-20 (9) | 58,173 | ab_http_flood, dns_tunnel_b32, hping_syn_flood, hping_udp_flood, hydra_ssh, nmap_connect, nmap_slow, nmap_syn, nmap_udp, nping_syn_flood, slowloris |
| site-C | r3test-01 … r3test-10 (10) | 49,098 | ab_http_flood, curl_http_flood, dns_tunnel_b32, dns_tunnel_b64, hping_syn_flood, hping_udp_flood, hydra_ssh, nc_scan, nmap_connect, nmap_fin, nmap_slow, nmap_syn, nmap_udp, nping_udp_flood, paramiko_bruteforce, py_slow_post |

* **Model.** The research code's `TabularMLP` (33 → 128 → 64 → 11). FedAvg cannot average the shipped
  gradient-boosting model, so all federated, centralised and local-only results here are for this
  network, not for the shipped model. Each is trained with the same optimiser (SGD, learning rate 0.01,
  momentum 0.9, batch 128) for 15 rounds of 2 local epochs. *Centralised* is one client holding all three
  sites' data; *local-only* is each site alone.
* **Standardisation.** Feature mean and variance come from each site's count, sum and sum of squares, so
  no rows are shared.
* **Measured like round 4.** Isotonic calibration on calibrate-01/02, a threshold for at most 0.5% false
  alarms in every view on calibrate-03/04, then one test on the ten r4test sessions and on CTU-Normal-27.
  *Known* and *new* are the mean recall over tools that were or were not in training, in the
  shared-address (`mixed`) view, which is the measure in round 4's replacement rule. The calibrate
  sessions are assumed to be held by the coordinator. A real federation would have to share them or
  calibrate per site.
* **Seeds.** 0, 1 and 2. Tables give the mean, with the range in brackets.

### Results

| Training | Known tools recall (mixed) | New tools recall (mixed) | False alarms normal | mixed | cold | CTU-Normal-27 |
|---|---|---|---|---|---|---|
| Centralised (all sites pooled) | 96.1% (95.4%–97.4%) | 46.1% (40.1%–50.9%) | 0.07% (0.02%–0.10%) | 0.12% (0.07%–0.19%) | 1.18% (0.49%–1.71%) | 0.02% (0.02%–0.03%) |
| **Federated, FedAvg + secure aggregation** | 96.8% (96.7%–96.8%) | 66.1% (64.0%–68.3%) | 0.12% (0.07%–0.16%) | 0.22% (0.18%–0.25%) | 1.96% (1.65%–2.20%) | 0.24% (0.22%–0.27%) |
| Federated, FedAvg (no masks) | 96.8% (96.7%–96.8%) | 66.2% (65.1%–67.7%) | 0.14% (0.10%–0.17%) | 0.23% (0.21%–0.26%) | 2.16% (1.77%–2.51%) | 0.24% (0.22%–0.28%) |
| Federated, robust aggregation | 96.6% (96.3%–96.8%) | 66.0% (64.0%–69.4%) | 0.09% (0.09%–0.10%) | 0.18% (0.17%–0.20%) | 1.88% (1.59%–2.26%) | 0.23% (0.22%–0.25%) |
| Local only, site-A | 95.0% (94.4%–96.1%) | 39.0% (31.3%–49.5%) | 0.13% (0.12%–0.14%) | 0.18% (0.15%–0.22%) | 2.45% (2.39%–2.57%) | 32.05% (8.58%–58.58%) |
| Local only, site-B | 94.7% (93.8%–95.4%) | 47.7% (42.0%–54.1%) | 0.34% (0.18%–0.54%) | 0.48% (0.33%–0.70%) | 1.73% (1.28%–2.45%) | 0.01% (0.01%–0.01%) |
| Local only, site-C | 98.2% (97.9%–98.5%) | 64.7% (63.6%–67.0%) | 0.14% (0.11%–0.18%) | 0.23% (0.21%–0.26%) | 1.22% (0.67%–1.71%) | 43.85% (30.10%–51.32%) |

For reference, round 4's gradient-boosting results on the same test, from
`artifacts/experiments/round-4/results.json` (not re-run):

| Model | Known (mixed) | New (mixed) | False alarms normal | mixed | cold | CTU-Normal-27 |
|---|---|---|---|---|---|---|
| Shipped model (round 2), on round 4's test | 96.9% | 60.1% | 0.11% | 0.21% | 1.10% | 0.01% |
| Round 4 candidate (not shipped) | 98.5% | 64.4% | 0.16% | 0.16% | 1.04% | 0.04% |

What this shows, for this data and this network only:

* **Federated vs local-only.** FedAvg over the three sites detected new tools better than site-A
  (39.0%) or site-B (47.7%) alone, and about as well as site-C alone (64.7%), which had already seen
  the most tools. The clearest gain is on normal traffic from another network: sites A and C never held
  any CTU capture, and alone they raised alarms on 32.1% and 43.9% of CTU-Normal-27 flows. The federated
  model, which learned site-B's CTU-Normal-20 traffic without receiving it, raised 0.24%.
* **Federated vs centralised.** Known-tool recall was the same (96.8% vs 96.1%). New-tool recall was
  *higher* for the federated model (66.1% vs 46.1%), and false alarms were somewhat higher (0.12% vs
  0.07% normal, 0.24% vs 0.02% on CTU-Normal-27). We did not find out why pooled training generalised
  worse here; with three seeds and one untuned network this should not be read as federation being
  better than pooling in general.
* **Against the shipped model.** The federated MLP is in the same range as the shipped gradient-boosting
  model on round 4's test (new tools 66.1% vs 60.1%, known 96.8% vs 96.9%), but its false alarms are
  higher: 0.24% on CTU-Normal-27 (vs 0.01%), where round 4's replacement rule allows at most 0.1% at the
  upper end of the 95% interval, and 1.96% in the no-context view, where the rule allows 1%. It would not
  pass that rule, and it was not proposed for shipping.

### Secure aggregation

* **In the training runs** (`fedavg.py`, masks from a shared seed that stands in for key agreement), the final masked-FedAvg model differed from the plain FedAvg model by at most 0.033, 0.040 and 0.033 in any parameter (seeds 0, 1 and 2). After one round the difference was 7e-6 (a one-round check run); the masks are float32 and about ten times larger than the updates, so rounding error is left when they cancel, and over 15 rounds of training it grows. Their test measures differed by at most 1.09 percentage points, because the calibration and threshold react to such small changes.
* **With X25519 key agreement** (`secure_agg.py`), on the three sites' real first-round updates (13,323 parameters): the masked updates summed to the true sum with a largest error of 7.1e-15 (the true sum's norm is 12.4). Each masked update had a cosine similarity of -0.004 to 0.014 with the real one and was 349–392 times larger, so the server could not read any site's update from what it received.
* Not tested: a client dropping out mid-round (the dropout recovery in `secure_agg.py`), and the mTLS transport.

### One malicious client

The research code's malicious participant was added as a fourth client. It holds half of site-A's
rows, labels every flow benign, multiplies its update by 5 and claims twice the largest dataset size.

| Aggregation with the malicious client | Known (mixed) | New (mixed) | False alarms normal | mixed | cold | CTU-Normal-27 |
|---|---|---|---|---|---|---|
| No attacker, FedAvg + secure aggregation (from above) | 96.8% (96.7%–96.8%) | 66.1% (64.0%–68.3%) | 0.12% (0.07%–0.16%) | 0.22% (0.18%–0.25%) | 1.96% (1.65%–2.20%) | 0.24% (0.22%–0.27%) |
| FedAvg | 47.1% (23.8%–67.2%) | 31.4% (0.0%–55.1%) | 0.14% (0.01%–0.31%) | 0.19% (0.03%–0.46%) | 0.27% (0.00%–0.43%) | 0.18% (0.02%–0.33%) |
| Robust (norm clipping + direction filter) | 96.6% (96.2%–96.9%) | 67.5% (63.8%–73.2%) | 0.12% (0.10%–0.14%) | 0.23% (0.18%–0.26%) | 2.34% (1.90%–2.63%) | 0.23% (0.22%–0.25%) |
| Coordinate median | 91.9% (87.6%–95.5%) | 72.1% (68.9%–75.6%) | 0.14% (0.04%–0.19%) | 0.16% (0.04%–0.24%) | 1.57% (1.41%–1.71%) | 0.20% (0.04%–0.42%) |
| Trimmed mean (1 each side) | 91.5% (87.9%–94.3%) | 67.1% (63.2%–69.5%) | 0.04% (0.04%–0.04%) | 0.06% (0.06%–0.07%) | 1.61% (1.53%–1.71%) | 0.17% (0.06%–0.24%) |

* **Plain FedAvg is not resistant.** One malicious client out of four cut known-tool recall from
  96.8% to 47.1% on average (23.8% in the worst seed) and new-tool recall to 31.4% (0% in one seed).
* **The robust rule held** in all three seeds: 96.6% known and 67.5% new, about the same as with no attacker (96.8% and 66.1%).
  Coordinate median and trimmed mean partly held (known 91.9% and 91.5%).
* Robust aggregation must see each update, so in this test the server saw individual updates. Secure
  aggregation and poisoning resistance were **not** demonstrated together.

### Limits

* Everything runs in one process on one machine. The networked version (`scripts/federated_network.py`,
  mTLS between processes) was not part of this measurement and uses synthetic data.
* The federated model is an MLP, not the shipped gradient-boosting model. Federation of the shipped model
  is **not implemented**.
* Robust aggregation needs every client's update in the clear, so it cannot be combined with the secure
  aggregation implemented here. This is stated in `ngfw/federated/fedavg.py`.
* The poisoning model is a single, simple attack (label flipping with boosting). Other attacks were not
  tested.
* The sites are three groups of sessions from one lab, not three organisations with different networks.
* The network, learning rate and number of rounds were the research code's defaults and were not tuned.
  Three seeds give a rough spread, not a confidence interval.

## 2. Zero Trust risk-based access

### What was run

```bash
python -m scripts.objective_zerotrust --out artifacts/experiments/objectives/zerotrust.json
```

The script starts the real FastAPI application in-process (FastAPI test client) with authentication on,
SQLite state and a keyed, hash-chained audit log in a temporary folder, the same set-up as the API tests.
Identities, device posture and grants are created through the API, and every access decision is made by
`POST /api/v1/access/evaluate`. The policy is the shipped `config/policy.yaml`.

**There is no real identity provider.** Identities and roles are records set by an administrator through
`PUT /api/v1/access/identities`. `mfa_passed` is the calling integration's statement; CogniSecure cannot
check MFA itself. There is also no feed of login events, so the risk signal was raised in-process, in two
ways: failed-login events fed to the running UEBA object (`observe_auth_failure`, as the built-in
simulator does), and flow records with a user name fed to `observe_flow`, which is what the pipeline does
for every inspected flow that carries a user. With no other signal, each failed login adds 9 points, up
to 45. In the shipped configuration AI
detections do not raise UEBA risk, because the model is not trusted (`NGFW_ML_ENFORCE` unset), so they
were not used.

### Decisions recorded

Risk is 10 for a subject with no history ("never fully trusted"). Thresholds come from the policy: a
medium resource asks for step-up at 45 and denies at 75; a critical one at 20 and 45.

| Step | Request | Risk | Decision | Reason given by the PDP |
|---|---|---|---|---|
| 1a | alice (developer) → git-server (medium), from dev 10.10.2.5, no MFA | 10 | ALLOW, session 1,800 s | dev → servers:22 permitted |
| 1b | same, after 3 failed logins | 27 | ALLOW | under the step-up threshold of 45 |
| 1c | same, after 5 failed logins | 45 | **STEP_UP** (obligation: mfa) | step-up authentication required |
| 1d | same, caller asserts MFA passed | 45 | ALLOW | under the deny threshold of 75 |
| 1e | JIT request: bob (finance) → ledger-db read, 30 min | 10 | grant **APPROVED** automatically | risk ≤ 25 |
| 1f | bob → ledger-db (critical, JIT only), with MFA | 10 | ALLOW, session 1,799 s | JIT grant valid; finance → db:1433 permitted |
| 1g | same, after 5 failed logins | 45 | **DENY** (obligation: notify_soc) | risk 45 reaches the critical deny threshold |
| 1h | continuous verification (the pipeline's housekeeping) | 45 | bob's session from 1f **revoked** | "risk rose to 45" |
| 1j | new JIT request by bob at risk 45 | 45 | grant **PENDING** (needs a person) | above the auto-approval limit of 25 |
| 1k | erin (developer): 30 ordinary flows over 30 minutes fed to UEBA (about 40 kB each, one laptop, one server) | 0 | — | an established ordinary profile scores 0 (an unknown subject scores 10) |
| 1l | erin → ci-runner (medium), from dev 10.10.2.8, no MFA | 0 | ALLOW | dev → servers:443 permitted |
| 1m | one flow: 600 MB upload from an unseen device to a new address, fed to UEBA | 56.8 | — | UEBA factors: volume 1.0, new device 1.0, new destination 0.5 |
| 1n | same request as 1l | 56.8 | **STEP_UP** | risk 57 over the step-up threshold of 45 |
| 1o | alice → git-server, action `admin`, with MFA | 45 | **DENY** | action 'admin' outside least-privilege scope ['read', 'write'] (just-enough access) |
| 2a | carol (employee) → intranet-portal, from corp 10.10.1.7 | 10 | ALLOW | corp → servers:443 permitted |
| 2b | same, from iot 10.40.0.7 | 10 | **DENY** | iot → servers:443 port not permitted |
| 2c | alice → git-server (SSH), from finance 10.10.3.20, MFA | 45 | **DENY** | finance → servers:22 port not permitted |
| 3a | dave (finance) → ledger-db read, no grant, MFA | 10 | **DENY** (obligation: request_jit) | no active Just-In-Time grant |
| 3b | JIT request: dave → ledger-db read, **1 minute** | 10 | grant APPROVED | |
| 3c | dave → ledger-db read, within the grant | 10 | ALLOW, session 59 s | grant valid for 59 s |
| 3d | dave → ledger-db **write** (grant is read only) | 10 | **DENY** | no active grant for that action |
| — | about 60 s after the grant, the application's own housekeeping loop | — | dave's session **revoked** | "session expired" |
| 3e | dave → ledger-db read, 62 s after the grant | 10 | **DENY** | no active Just-In-Time grant |
| 3f | grant list | — | grant status **EXPIRED** | |

Segmentation checks made directly on the PDP in the same run: iot → db:5432 refused, corp → db:1433
refused, db → corp:22 refused, dev → db:5432 permitted.

### Audit

The audit log held 31 records from the scenario: 16 `zt_access` decisions (7 ALLOW, 7 DENY, 2 STEP_UP),
2 `zt_session_revoked` records (bob, "risk rose to 45"; dave, "session expired"), and 13 administrative
records (5 identities, 5 posture updates, 3 JIT requests). `GET /api/v1/audit/verify` returned
`valid: true, keyed: true, complete: true` over all 31 records. The API's rate limit stayed on: one request
got HTTP 429 and was retried after a one-second wait (recorded in the step log). The records, with their hashes, are in
`zerotrust.json` under `audit_entries`.

### Limits

* No identity provider, no single sign-on and no MFA check. A caller with an analyst credential states
  who the user is and whether MFA passed.
* The risk signals were injected in-process. In the product nothing feeds login failures to UEBA except
  the simulator. Flow-based scoring happens only for flows that carry a user name. The product's own
  sensors never attach one; only flows posted to the API with a `user` field do. Without an identity
  integration, UEBA would see no users in a real deployment.
* UEBA weights and thresholds are hand-set in `ngfw/zerotrust/ueba.py` and `config/policy.yaml`. They
  have not been tuned or validated on real user behaviour.
* Micro-segmentation here is a policy decision on an access request. On traffic, the gateway only
  enforces it when `segmentation_mode` is `enforce`; the default is `monitor`. This demo did not test
  enforcement on traffic.
* There is no policy enforcement point in front of the resources (no proxy). An ALLOW is a decision,
  not a connection.
* The reason text for step 3d says "no active grant", which is true for the write action but does not
  say that a read grant exists.

## 3. Encrypted traffic from flow metadata

### What was run

```bash
python -m scripts.objective_encrypted --lab ~/Desktop/Capstone/CogniSecure-datasets/lab-v2 \
    --model artifacts/flow_model --check-data ~/Desktop/Capstone/CogniSecure-datasets/built/round-4 \
    --benign-pcap ~/Desktop/Capstone/CogniSecure-datasets/ctu-normal-27/2017_04_30-normal.pcap \
    --out artifacts/experiments/objectives/encrypted.json
```

* **Model.** The shipped model (`2fff253d71c0`, round 2, gradient boosting) at its own threshold
  (0.920). It was trained only on train-* and CTU-Normal-20, so the 28 sessions used here (r2test-*,
  r3test-*, r4test-*) are unseen. Its training attacks included `hydra_ssh` but no other attack on an
  encrypted service.
* **Flows.** Each session is replayed through the production extractor and `FeatureBuilder` in live
  order, in the `normal` view (each attacker has its own address). Labels come from the session
  manifests. For r4test-* and CTU-Normal-27 the rebuilt rows were checked against the published round 4
  dataset and are identical.
* **Encrypted services in the lab:** HTTPS (nginx with TLS on TCP 443), QUIC (aioquic on UDP 443) and SSH
  (OpenSSH on TCP 22). No HTTP flood in the lab uses TLS (`ab`, `curl` and the Python floods use port 80),
  so there is no "ab over TLS" to measure.
* **What the model sees.** Sizes, packet counts, timing, TCP flags, how the connection ended, and what
  the same source did in the previous 60 seconds. It never sees payload or handshake fields.

### Results: normal encrypted traffic

| Traffic | Normal flows | False alarms | 95% interval (Wilson) |
|---|---|---|---|
| HTTPS, TCP 443, lab | 10,514 | 0 | 0 – 0.037% |
| QUIC, UDP 443, lab | 171 | 0 | 0 – 2.2% |
| SSH, TCP 22, lab | 1,363 | 0 | 0 – 0.28% |
| **All encrypted, lab** | **12,048** | **0** | **0 – 0.032%** |
| All normal lab flows, any port (for comparison) | 43,067 | 44 (0.10%) | 0.076% – 0.137% |
| HTTPS, TCP 443, CTU-Normal-27 (real Windows host) | 9,325 | 0 | 0 – 0.041% |
| Other ports, CTU-Normal-27 | 28,978 | 3 (0.010%) | 0.0035% – 0.030% |

CTU-Normal-27 has no QUIC or SSH flows. It was not used to train the shipped model, but it has been used
for evaluation since round 2, so it is no longer a fresh test (see
[ACCEPTANCE_MATRIX](ACCEPTANCE_MATRIX.md)). The QUIC sample is small: 171 flows can only show that the
false-alarm rate is probably under about 2%.

### Results: attacks on encrypted services

Flow-level recall of the shipped model on attack flows to TCP 443, UDP 443 or TCP 22.

| Tool | Service | In the shipped model's training? | Flows flagged |
|---|---|---|---|
| hydra_ssh | SSH password guessing | yes | 57 / 57 (100%) |
| paramiko_bruteforce | SSH password guessing | no | 135 / 156 (86.5%) |
| medusa_ssh | SSH password guessing | no | 3 / 76 (3.9%) |
| ssh_client_bruteforce | SSH logins in a shell loop | no | 0 / 124 (0%) |
| nping_syn_flood | SYN flood to TCP 443 (no handshake) | no | 1,683 / 1,697 (99.2%) |
| scan probes that hit port 22 or 443 (nmap syn, connect, fin, xmas, ack) | — | partly | 44 / 48 |
| **All attack flows on these ports** | | | **1,922 / 2,158 (89.1%)** |

The overall figure is dominated by the SYN flood, which never reaches the TLS layer. For the attacks
that do use an encrypted protocol, SSH password guessing, the result depends on the tool: 100% for the
tool in training, 86.5% for paramiko, and almost nothing for medusa and the OpenSSH client loop. The
round 4 work found the same gap ([AI_MODEL_VALIDATION](AI_MODEL_VALIDATION.md)). In the product the
deterministic SSH rules, not the model, are the main protection against password guessing.

### TLS handshake fields

The offline PCAP tool (`ngfw/capture/pcap_flows.py`) parses the TLS ClientHello (cipher and extension
counts, SNI, a JA3-style string) for investigation. It is **not a model input** and live capture does
not provide it. In the lab captures it parsed 0 of 10,514 normal HTTPS flows, because the lab records
only the first 190 bytes of each packet and the ClientHello is 1,546 bytes. In CTU-Normal-27, a
full-length capture, it parsed 9,264 of 9,325 HTTPS flows. **TLS or QUIC handshake analysis is not
implemented** in detection on this branch, and nothing in this section measures it. This demonstration
only counts what the existing parser already returns; it adds no parsing.

### Limits

* The lab's normal HTTPS, QUIC and SSH come from a few scripted clients (curl, aioquic, OpenSSH with a
  key). Real encrypted traffic is far more varied; CTU-Normal-27 is one real Windows host.
* Recall is per flow, in the view where each attacker has its own address. When an attacker shares an
  address with a normal user, recall was lower in round 4.
* No attack in the lab hides inside TLS or QUIC (for example a TLS-wrapped HTTP flood or C2 over HTTPS).
  Those cases were not measured.

## Files

| File | What it holds |
|---|---|
| `scripts/objective_federated.py` | Federated, centralised, local-only, poisoning and secure aggregation runs |
| `scripts/objective_zerotrust.py` | The scripted Zero Trust scenario through the API |
| `scripts/objective_encrypted.py` | The encrypted-traffic measurement |
| `artifacts/experiments/objectives/federated.json` | Every run and seed, with per-view and per-tool results |
| `artifacts/experiments/objectives/zerotrust.json` | Every request and response, and the audit entries |
| `artifacts/experiments/objectives/encrypted.json` | Counts and intervals per service and per tool, capture hashes |
