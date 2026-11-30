# Version 2 engineering audit

Audited: v1.2.0 (commit `da3073b`), 2026-11-30, on branch `overhaul/v2.0.0`. The v1.1.0 audit is in
[ENGINEERING_AUDIT.md](ENGINEERING_AUDIT.md).

**Baseline:** all 11 areas of the v1.2.0 suite passed again (253 product tests with 1 skipped, 43 kernel
tests, 8 live gateway tests, 13 deployment file checks, 41 deployment checks). **It missed every finding
marked `R` below.** Its "normal traffic is never blocked" test opened about one connection a second to
each of two addresses. Ordinary browsing is far busier than that.

**Evidence:** `R` = reproduced by running v1.2.0 code. Scripts and raw output are in
[research/evidence/v1.2.0-baseline](research/evidence/v1.2.0-baseline). `I` = found by reading the
code, not executed. To reproduce: check out `v1.2.0`, and run the named script in the
`cognisecure/ngfw:1.2.0` image with `--network none`, the repository mounted at `/repo` and `/tmp` as the
working directory.

**Status** is tracked in the last section of this file. A finding is closed only when its test passes.

## Critical

| ID | Component | Finding and cause | Impact | Reproduce | Fix and test |
|---|---|---|---|---|---|
| V1 | `dataplane/inline.py`, `protections.py` | **Inline mode treats every new connection as a scan probe.** The rules see only the first SYN, which always looks like a tiny flow with no reply. | Successful connections to 15 servers in 10 s get the **user blocked for 30 minutes**. | R: `inline_probe` 1 | Judge connections by outcome. Test: busy browsing is never blocked, and a real scan is |
| V2 | same | **Inline mode treats every new connection as half-open.** Same cause. | 100 successful connections in 10 s are blocked as a SYN flood. | R: `inline_probe` 2 | Count only handshakes that did not complete. Test both cases |
| V3 | `protections.py` | **Brute-force detection counts connections, not failures**, including to databases, LDAP, SMB and Redis. | 12 successful database connections in 30 s block an application server. | R: `inline_probe` 3 | Separate login services from connection-pooled services. Test pooled clients |
| V4 | `dataplane/inline.py` | **Inline mode ignores the trusted-device list.** | A device the administrator marked as never to be blocked is blocked. | R: `inline_probe` 4 | Check trust in the packet path and in the shared safety gate |
| V5 | `zerotrust/ueba.py`, `firewall/pipeline.py` | **An AI score alone ends access sessions**, whatever `NGFW_ML_ENFORCE` says. | A false alarm signs out real users. | R: `gates_probe` 1 | Unvalidated AI scores must not change risk |
| V6 | `backup.py` | **Restoring a backup can cancel an emergency stop.** The stop is stored in the database being replaced. | Blocking restarts without an administrator's decision. | R: `gates_probe` 4 | Keep an active stop through a restore |
| V7 | `data/`, `models/` | **The synthetic data gives away its labels, and the AI uses features that live capture never fills in.** All 1,921 sampled port-80 flows are attacks. TCP flags are set from the class name. No port-443 flow lacks TLS details, but every live one does. | All 16 ordinary connections tested without TLS details were flagged. The reported 99.5% recall does not carry over to real traffic. | R: `model_probe` | One extractor for training and serving, real packets, and data split by capture session |

## High

| ID | Component | Finding and cause | Impact | Reproduce | Fix and test |
|---|---|---|---|---|---|
| V8 | `dataplane/nfqueue.py` | **Packets wait for the API.** Flow batches are posted from the packet callback, with a 5 s timeout. | A slow API held packets for 3 s. | R: `inline_probe` 5 | Send from a background thread with a bounded queue |
| V9 | same | **Flow records are dropped when the API is unavailable**, with only a log line. | Detection gaps that monitoring does not show. | R: `inline_probe` 6 | Retry, limit memory and count losses |
| V10 | `backup.py` | **Restoring a backup brings back ended login and access sessions.** | A stolen session that was ended works again until it expires. | R: `gates_probe` 4 (login sessions). Access sessions: I | Clear both on restore |
| V11 | `zerotrust/pdp.py` | **People can approve their own JIT requests** if they request access for someone else. The requester is not recorded. | Separation of duties can be bypassed. | R: `gates_probe` 2 | Record the requester and refuse their approval |
| V12 | `zerotrust/pdp.py` | **Device posture never expires.** | A three-year-old pass still allowed access. | R: `gates_probe` 3 | Add a maximum age, and check it during sessions too |
| V13 | `soar/` | **Playbooks ignore the trusted-device list.** | A trusted device was isolated. | R: `gates_probe` 6 | Check trust in the shared gate |
| V14 | `data/loaders.py` | **Unrecognised labels become `BENIGN`** for both CIC and UNSW. | Attacks are used for training and scored as normal traffic. Earlier benchmark numbers may be affected. | R: `gates_probe` 7 (CIC). UNSW: I | Reject unknown labels and test every mapping |
| V15 | `data/loaders.py`, capture | **The same feature has different meanings across sources.** For example, the down/up ratio counts packets in CIC but bytes here. CIC sizes leave out headers. UNSW's `pkt_len_max` is loaded from its mean packet size. | Cross-dataset results are not valid. | I | Keep a provenance table. Use only features that match |
| V16 | `data/preprocess.py`, `models/engine.py` | **Evaluation leaks.** Data is split at random by flow with no duplicate check. One validation set is used for early stopping, stacking and choosing the threshold. | Results are too optimistic. | I | Split by capture session, remove duplicates and use a separate calibration set |
| V17 | `dataplane/nfqueue.py` | **Inline rules are not audited.** Inline shadow-mode decisions create no alert. | Blocks are missing from the evidence trail. | I | Pass inline decisions to the API for auditing |
| V18 | `dataplane/nfqueue.py` | **Traffic that cannot be inspected is accepted without being counted.** This includes ICMP, fragments and other protocols. | Operators cannot see what is not inspected. | I | Count it and show it as `UNINSPECTED` |
| V19 | `protections.py` | **Slow scans are not detected**: one port a second never reaches 15 in 10 s. | Reconnaissance is missed. | R: permanent v1.2.0 test | Add a detector that does not depend on speed |
| V20 | `serving/worker.py` | **Nothing sends flows to the scale-out workers** (H10). | Scaling does not work. | I | Implement and test it, or remove the claim |

## Medium

| ID | Component | Finding | Fix |
|---|---|---|---|
| V21 | `capture/pcap_flows.py` | A second flow extractor differs from the live one: it guesses direction from the first packet and does not split flows when they close. (I) | Use one extractor |
| V22 | `models/engine.py` | Whether each model in the ensemble helps was never measured against a simple baseline on realistic data. The old CIC results show Random Forest beating the ensemble on accuracy and macro F1. (I) | Ablation study. Serve only what helps |
| V23 | Operations | No scheduled backups, log rotation or certificate-expiry warning. (I) | Implement and test |
| V24 | Console | No automated browser tests, or separate pages for some required areas. (I) *Corrected: this first said there was no theme choice. v1.2.0 already had light and dark themes.* | Implement and test |
| V25 | Tests | Suites do not consistently fail when no tests run, or when a required test is skipped. (I) | Use one strict runner |
| V26 | `integrations/connectors.py` | Nothing uses it. (I) | Keep it, and document it as unavailable |
| V27 | DNS, TLS and QUIC | Live capture does not analyse DNS, or record TLS or QUIC details. (I) | Implement only what can be tested. Document the rest |
| V28 | `zerotrust/pdp.py` | `mfa_passed` comes from the calling integration and cannot be checked without an identity provider. (I) | Document the trust boundary. Live test: blocked |

## Low

| ID | Finding |
|---|---|
| V29 | `datetime.utcnow()` is deprecated but still used in SIEM and federated certificate code. (I) |
| V30 | The inline and API processes count automatic-block limits separately, so the total can exceed the configured limit. (I) |

## Corrections to the v1.2.0 reports

- v1.2.0 reported that normal traffic was not blocked. That was true only for its light test. In inline
  assisted or autonomous mode, **normal busy traffic is blocked** (V1–V3). Do not use v1.2.0 inline
  enforcement on a real network. Passive monitoring is not affected by V1 and V2, but V3 applies there too.
- "AI verdicts only recommend" was true for firewall rules but **not for access sessions** (V5).
- "Trusted hosts are never blocked" was true only for the API's own rules, not inline mode (V4) or playbooks (V13).
- The emergency stop does survive a restart, as reported. It **does not survive a restore** (V6).
- The older public-dataset results in `artifacts/benchmarks` used the faulty label mapping (V14) and
  mismatched features (V15). They are kept as history and must not be cited.

## Status

Updated 1 December 2026, for 2.0.0-rc1. **Closed** means that the finding's test passes.

| Findings | Status |
|---|---|
| V1–V3 (normal users blocked) | **Closed.** 240 of 240 connections now succeed on a live gateway (1.2.0: 17). In replays, 0 normal lab users were blocked (1.2.0: 300), and no real browsing traffic was (1.2.0: 6,605 decisions) |
| V4, V5, V6, V8–V14, V17, V18 | **Closed** |
| V7, V15, V16, V21, V22 (AI) | **Closed:** one extractor, real packets, splits by session and an ablation study. The new model's limits are in [AI_MODEL_VALIDATION](AI_MODEL_VALIDATION.md). Comparisons with public CSV datasets are still not valid, so none are claimed |
| V19 (slow scans) | **Closed:** alerts at every tested speed. Mixing in as many successful new targets as failed ones still evades it, and a test records this |
| V20 (scale-out workers) | **Open.** Not implemented or claimed |
| V23 (operations) | **Mostly closed:** scheduled backups, disk and certificate warnings, and limits on container logs. **Audit log rotation is still not automatic** |
| V24, V25 (console and test runner) | **Closed** |
| V26 (`connectors.py` unused) | **Accepted.** Documented as unavailable |
| V27 (DNS, TLS and QUIC) | **Partly closed.** Plain DNS names are analysed. TLS and QUIC handshakes are not |
| V28 (`mfa_passed`) | **Accepted risk,** documented. Testing it needs an identity provider |
| V29, V30 | **Open** (low) |

More problems were found and fixed while building version 2. They are listed in the
[security assessment](V2_SECURITY_ASSESSMENT.md#vulnerability-register).
