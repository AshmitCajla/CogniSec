# Test reports

Full run on commit `b7d07d3`, 30 November 2026, on a fresh image (`sha256:4c0e65401b7a…`). Docker Desktop
on an Apple silicon Mac, Linux 6.12.76 (arm64), Python 3.12.16. **Only documentation changed between that
commit and the release.** Reproduce it with `FINAL=1 make security-test`. Scanner results can change as
new vulnerabilities are published.

| Area | Result |
|---|---|
| Product and API security | **PASS:** 253 passed, 1 skipped (CIC-IDS2017 data is not available) |
| Firewall on a real kernel with real packets | **PASS:** 43 |
| Full journey on a live gateway | **PASS:** 8 (4 scenarios, each with passive and inline monitoring) |
| Deployment file validation | **PASS:** 13 |
| Running production stack, TLS and gateway privileges | **PASS:** 41 |
| Static analysis: errors (ruff), high-severity security (bandit) | **PASS** |
| Known vulnerabilities: Python and console packages | **PASS:** none known |
| Secrets in files and Git history | **PASS** (one exact false alarm is ignored; see `.gitleaksignore`) |
| Fixable HIGH and CRITICAL vulnerabilities in the image | **PASS:** 0. Vulnerabilities without a fix are not counted |

The first full run **failed** 3 of 11 areas: a test expected the wrong number of model files, the secret
scanner flagged a harmless test token, and `libzstd1` in the image needed a security update. All three
were fixed, and everything was run again.

## 1. Security

[SECURITY_HARDENING](SECURITY_HARDENING.md) lists each control and its test. All listed automated tests
passed. Every registered HTTP route was checked for authentication, and a second source checks that none
is missed. An earlier version of this test missed 13 routes in the shipped FastAPI version. They were
protected, but they had not been checked.

**Not tested:** a live XSS or SSRF attack, OIDC with a real provider, Envoy with a real application, the
self-service password reset (it does not exist), automatic certificate renewal, and an independent
penetration test.

## 2. Firewall enforcement

Each result was checked with real traffic between isolated network namespaces, and most were also checked
against the kernel's rules.

| State | Result | Evidence (`tests/enforcement/test_kernel.py` unless noted) |
|---|---|---|
| ALLOW | Traffic passes. It does not override a block | `test_monitor_and_allow_…`, `test_conflicts_…` |
| BLOCK | TCP, UDP and ICMP dropped, on IPv4 and IPv6; single addresses, networks, ports and protocols | `test_block_drops_…` and others |
| MONITOR | Traffic passes and is counted. The kernel log message itself was not checked | `test_monitor_and_allow_…` |
| RATE_LIMIT | Over 300 of 400 packets returned without a rule; fewer than 150 with one | `test_rate_limit_drops_excess_only` |
| ISOLATE | Both directions dropped | `test_isolate_cuts_both_directions` |
| UNINSPECTED | Recorded and allowed. **Checked without live packets** | `test_failsafe_monitors_when_model_errors` |
| Expired rule | Removed from the kernel and traffic returns, with and without saved state | `test_block_expires_in_the_kernel` |
| Conflicting rules | The most severe wins, whichever was added first | `test_conflicts_resolve_by_severity_…` |
| Unknown traffic | Allowed when no rule applies. AI verdicts only recommend | `test_normal_traffic_is_never_blocked` (end to end) |
| Enforcement failure | Reported as failed. Operator changes are undone; automated rules are retried | `test_backend_failure_is_reported_…` |

Also verified: host and gateway modes, NFQUEUE, 20 rules added at once, two enforcers sharing rules (in
one test process), no duplicates after restarts, other tables left unchanged, lockout protection, and
the emergency stop. **API, console and audit results were not checked for every state individually.**
The end-to-end tests check all the layers except the console itself for BLOCK. The console was checked
separately in simulation mode.

### Failure scenarios

| Scenario | Tested? | Result |
|---|---|---|
| `nft` missing or failing | Yes (removed from the path) | Reported; **traffic is unprotected**; recovers automatically on the next reconcile |
| No permission, so the kernel refuses rules | Yes (non-root process) | Reported as unhealthy |
| A rule cannot be deleted | Yes | The rule stays visible and enforced |
| Rules changed or deleted by something else | Yes (3 ways) | Detected and restored on the next reconcile |
| State storage unavailable or out of sync | **Simulated** | Existing rules stay, new ones apply, and both are saved when it returns. **A live Redis server was not disconnected** |
| API restart | Yes (end to end) | Blocks stay in force throughout |
| Reboot | **Simulated** (all rules cleared) | Saved rules return when the service starts |
| Sensor killed, passive or inline | Yes (end to end) | The service exits with an error; blocks stay; other traffic still flows; it recovers once restarted. In the test, the restart was manual |
| AI prediction fails | Yes (without live packets) | Recorded as *uninspected* |
| Model files missing or altered | Yes (without live packets) | Refused before loading. **The running service was not tested without a model** |
| Broken database, configuration and packages | Yes | The emergency stop still opens the network, and warns if it could not be saved |
| Redis worker crash | Not applicable | Workers do not work. Failed batches are kept (tested with a stand-in for Redis) |
| Running out of memory, CPU or disk | **Not tested** | Only size limits, memory bounds and refusing excess requests were tested |

Failures and recoveries create audit records and metrics. Alert rules were validated, but **no alert was
sent to anyone**, because Alertmanager was not connected.

## 3. State transitions

| Transition | Tested | Checked |
|---|---|---|
| MONITOR → BLOCK → ALLOW | Yes | Kernel traffic |
| BLOCK → expired; BLOCK → unblocked | Yes | Kernel and traffic. Unblocking was also checked end to end: traffic recovered within 0.1 s and stayed up |
| Shadow → assisted | Yes | Nothing blocked, then really blocked (end to end) |
| Trusted ↔ untrusted device (posture) | Yes | Unknown → compliant → non-compliant. Losing compliance ends the session |
| Trusted ↔ untrusted host | Yes | Actions and audit records. Traffic was not checked with real packets |
| Signed in → expired, idle, logged out, demoted or disabled | Yes | API access; open event streams (by revoking sessions) |
| Access grant → revoked by a role change | Yes | Two policy engines sharing one SQLite file. **Expiry over time was not tested** |
| Healthy → degraded → recovered | Yes | `/readyz` |
| Enforcing → failed → recovered | Yes | Kernel, traffic and status |
| Enforcing → emergency stop → restart → resume | Yes | Kernel and traffic |
| Approval pending → rejected, or approved and executed | Yes | Each is decided only once; also manually with two Redis clients |

**Not checked for every transition:** the console, metrics and notifications. Recheck these after any
change to them.

## 4. AI detection

**Real packets in the lab (the most important result).** Ordinary connections were sent through the live
gateway, with 25 rounds of one IPv4 and one IPv6 connection in each monitoring mode. In the recorded
runs, **50 of 50 were misclassified as DOS or DDOS, in both modes**. Nothing was blocked, even in
autonomous mode, because AI verdicts need approval by default. The connections were short and very fast,
so this is not an error rate for real networks. The final run repeated the same checks and passed, but
its output did not record the misclassification count.

**Synthetic traffic (seed never used for training, 6,000 flows).** It comes from the same generator as
the training data, so it is much easier than real traffic.

| Model | True positives | False positives | Missed | True negatives | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| PyTorch | 2,644 | 7 | 14 | 3,335 | 0.9974 | 0.9947 | 0.9960 |
| ONNX with the graph model (identical labels) | 2,644 | 7 | 14 | 3,335 | 0.9974 | 0.9947 | 0.9960 |
| ONNX without the graph model (99.88% the same) | 2,642 | 11 | 16 | 3,331 | 0.9959 | 0.9940 | 0.9949 |

With the 1.1 inline sensor's input errors, missed attacks rose from 14 to 120, and false positives from 7
to 13. The production service uses PyTorch.

**Adversarial changes to synthetic attack flows** (PGD, share still detected):

| Size of change | Ensemble | With autoencoder |
|---|---|---|
| None | 99.9% | 99.9% |
| 0.25 | 98.0% | 98.0% |
| 0.5 | 93.2% | 95.9% |
| 1.0 | **46.5%** | 93.9% |

The attack was built against one model and transferred to the others, so a direct attack may do better.
**This is not proof of real-world robustness.** The rate-based rules caught all four modified attack
types in that test, but a separate test shows that **scanning one port a second is not detected**.

Also tested: missing, extreme and non-finite values, altered files, schema mismatches, and concurrent
predictions. **Not tested:** poisoned training data, real traffic, GPU, and public datasets (the older
figures were not re-measured). Drift detection passed on synthetic changes only.

## 5. Performance and reliability

Measured in Docker Desktop on an 8-core Apple silicon Mac that was also in use, with synthetic traffic.
**The measurements were not repeated on the final image.** They used the same model and pinned Python
packages. Later changes were Debian updates, tests, tools and documentation, plus a shared route-listing
helper that does not handle traffic. Results
varied by up to 2x between two runs. Raw data from the second: [measurements.json](measurements.json).

| Measure | Result |
|---|---|
| Flows sent one at a time | 19–40 a second (median 24–54 ms) |
| Batches of 100, one client | 473–796 flows a second (median 123–190 ms) |
| Batches of 100, **eight clients** | 457–483 flows a second in total (median 1.6–1.7 s). **More clients do not add speed** |
| Console API reads | Median 1–3 ms **with little data**. Larger audit logs are slower |
| Adding a rule and confirming it in the kernel | Median 23–33 ms (10 rules), 66–67 ms (1,000 rules) |
| Packet parsing alone | About 20,000 packets a second on one core. **NFQUEUE throughput will be lower** |
| Memory | 535 MB after startup, 690 MB after about 18,000 flows |
| Scan to visible block (live gateway) | 3.4–3.5 seconds, including the scan and polling |

**Not measured:** real gateway throughput or added latency, packet loss, CPU use, large audit logs,
console rendering speed, and long runs. No memory-leak claim is made.

## 6. Console

Checked by hand in a browser during development, using a container in simulation mode. All 10 pages loaded
without errors, in wide and phone layouts, with no horizontal page scrolling. The main workflows were
checked against the API: rules (add, cancel, refuse, delete, roll back), emergency stop and resume, device
isolate, unblock and trust, alerts, approval rejection, automation mode, access requests, audit
verification, backup and sign-out. A notice about AI enforcement was added to the Response page
afterwards. It builds, but was not checked in a browser.

**There are no automated browser tests.** These were not clicked: editing a rule, blocking a host,
removing trust, removing a device, approving a response, undoing a response, managing grants, sessions,
identities and posture, users, keys and password changes, exports, threat intelligence, and
verifying lower-role views in a browser. Their APIs have tests, except where noted in the acceptance
report. The console was also not tested with a screen reader or while enforcing.
