# Acceptance matrix

Version 2.0.0-rc2. Every section of the completion mission, what rc1 had, what changed, the evidence
and the result. **Nothing was marked VERIFIED just by reading code.** The exact test results for the released
commit are in its release manifest. **If a suite fails on that commit, no release is built.**

**VERIFIED:** tested as described, within the stated limits. **PARTIAL:** some of it was tested.
**NOT IMPLEMENTED:** it does not exist. **BLOCKED:** it needs time, hardware, people or a decision from outside.

## Security (§3)

| Requirement | In rc1 | Gap | Change in rc2 | Test or evidence | Status |
|---|---|---|---|---|---|
| MFA for local administrators | None | All of it | TOTP and recovery codes. Codes work once, across processes. Encrypted secrets. Required for administrators by setup | `tests/auth/test_mfa.py`, browser, gateway and running deployment | **VERIFIED** (not phishing-resistant) |
| Passwords, lockout and sessions | Yes | No limit on sessions, and wrong codes had to count | Session limit. Wrong codes count, and the password alone does not reset the count | `test_mfa.py`, `test_authentication.py` | **VERIFIED** |
| Session rotation | New session at each sign-in | Sessions are not replaced during use | Turning two-step sign-in on or off, or changing a password, ends other sessions | Same | **PARTIAL** |
| Roles and API access | Checked for every route | New routes | Added to the route checks. Required users can do nothing else until they enrol | `test_roles.py`, `test_mfa.py` | **VERIFIED** |
| API keys and expired credentials | Keys never expired | Expiry | Optional expiry, refused once reached | `test_outbound.py` | **VERIFIED** |
| CSRF, XSS, injection, path traversal, uploads and unsafe data | Tested | More injection payloads | Added | `tests/security/`, browser | **VERIFIED** for tested cases. There may be others |
| SSRF and token leaks | Not attacked | **Redirects could receive tokens** | Redirects, other address types and very large replies are refused | `test_outbound.py`, with a real redirecting server | **VERIFIED** for tested cases |
| Rate limits, headers, validation and audit of security actions | Tested | New actions | MFA and key actions are audited, without secrets | `test_mfa.py`, `test_outbound.py` | **VERIFIED** |
| Secrets, TLS and container privileges | Tested | New key | A separate MFA key, never shown or logged | Deployment suites | **VERIFIED** in the test stack. TLS renewal not tested |
| Request smuggling | Not tested | Same | None | — | **NOT VERIFIED** (counts as PARTIAL) |
| Vulnerability reporting | Instructions without a contact | The contact | Full instructions and steps for the owner | [SECURITY](SECURITY.md#report-a-vulnerability) | **PARTIAL.** Contact: **BLOCKED** (owner) |

## Firewall (§4)

| Requirement | In rc1 | Gap | Change in rc2 | Test or evidence | Status |
|---|---|---|---|---|---|
| Real, confirmed blocks, expiry, IPv4 and IPv6, atomic changes, rollback, other tables, restart and emergency stop | Kernel lab | Overload and spoofing | Both included in readback and the emergency stop | `tests/enforcement` and `tests/e2e` (**real kernel and packets**) | **VERIFIED** in an isolated lab |
| Anti-spoofing | None | All of it | Off, monitor or drop. Management addresses are exempt | `tests/enforcement`, IPv4 and IPv6 | **VERIFIED** in the lab. **Off by default** |
| SYN floods and scans | Yes | FIN, NULL and Xmas scans | An alert | Live gateway, IPv4, both modes | **VERIFIED** for tested traffic |
| ICMP floods | None | All of it | Rate limit for requests. Live tests found and fixed limiting the victim | Live gateway, IPv4 and IPv6, both modes | **VERIFIED** for tested traffic |
| Slowloris | Missed | All of it | An alert. Blocking is optional | Live gateway, IPv4 and IPv6, both modes. Replay: 5 of 8 runs | **PARTIAL** |
| UDP floods and connection exhaustion | Yes | Floods inside one flow | None | Replays: nping UDP flood 0 of 6 | **PARTIAL** |
| DNS abuse | Alert only | Some tunnels are missed | None | Replays: base64 6 of 6, base32 1 of 3 | **PARTIAL** |
| Malformed packets | Yes, using Scapy | A third-party parser | Our own parser: 0 differences on 8.7 million packets, and fuzzed | `test_packet.py`, saved comparison | **VERIFIED** for the test data. **Malformed IPv6 was not tested against a real kernel** |
| Inline overload | Unknown | It could drop traffic | Limited inspection. Extra packets pass, and are counted and alerted | Kernel and live gateway | **VERIFIED** in the lab. **Uninspected packets are a risk** |
| Physical gateway | Not tested | All of it | Tools and steps | [validation](../validation/README.md) | **BLOCKED** |

## AI (§5)

| Requirement | Gap | Change in rc2 | Test or evidence | Status |
|---|---|---|---|---|
| Sources, hashes, labels, leaks, duplicates, imbalance and session splits | Round 3 data | Round 3 data, with sessions reassigned and tools allowed in each split | `round-3/dataset_manifest.json`, `test_dataset_builder.py` (the round 3 reassignment itself is checked by the experiment, not by these tests) | **VERIFIED** as recorded |
| Better detection of new attacks | The selection data had no unseen tools | Round 3, planned in advance, with seven completely new tools | Saved results. **Shipped model: 49.1%. Candidate: 52.0%** | **NOT ACHIEVED** (counts as PARTIAL). Model not replaced |
| Per-class results, F1, FPR, FNR, confusion matrices, calibration, drift and cross-validation | Cross-validation and drift | Added | Saved results. One cross-validation fold had no attacks | **VERIFIED** as calculations |
| Other networks | Two public captures, both similar | None. CTU-27 is no longer unseen | — | **PARTIAL.** Real traffic: **BLOCKED** |
| No blocking by AI alone, and approval by people | Already off | Still off. Approvals update the response's result | `test_ml_gate.py`, `test_soar.py`, `test_cli.py` | **VERIFIED.** One of five requirements is met, so **it stays off** |
| UNSW-NB15 and CIC-IDS2017 | Not available | None | — | **BLOCKED** (owner) |

## Zero Trust and SOAR (§6)

| Requirement | Gap | Change in rc2 | Test or evidence | Status |
|---|---|---|---|---|
| No claim of cryptographic device identity | None | Clearer limits | [THREAT_MODEL](THREAT_MODEL.md#assumptions) | **VERIFIED** as a review of the documents. **Cryptographic identity: NOT IMPLEMENTED** |
| Zero Trust decisions | No real identity provider or proxy | None | `test_audit_and_state.py`, `test_v2_regressions.py` | **PARTIAL** |
| Every playbook step: success, failure, permission, partial failure and undo | Not tested for each step | Every playbook in six situations, every firewall step failing, and each role | `tests/unit/test_soar.py` | **VERIFIED** with a simulated firewall. Kernel behaviour is tested separately, not for each step |
| Time limits | None | No new step starts after 30 seconds. Firewall commands have their own limit | Same | **PARTIAL.** A step that has already started is not stopped |
| An incomplete response never reports success | **It could** | Nine clear states. Unknown states are refused | Same | **VERIFIED** |
| Undo, and recovery after a sudden stop | **Undo could delete other rules**, and was lost on restart | Only undoes its own rules, waits for the kernel, is saved, and lists what cannot be undone. Runs cut off are *interrupted* | Same (includes a real kill) | **VERIFIED.** Ended sessions and notifications cannot be undone |
| External tickets and notifications | None | Never shown as delivered | Same, plus a local webhook in `monitoring` | **PARTIAL** |

## Reliability (§7)

| Requirement | Change in rc2 | Test or evidence | Status |
|---|---|---|---|
| Database integrity and migrations | Copied, then changed in one step. Newer versions are refused | `test_data_safety.py`: failed, killed and simultaneous starts | **VERIFIED** (SQLite) |
| Backup, checks and restore to a separate location | All audit files included. Interrupted restores are detected | Killed at every file step. A gateway restored into separate folders | **VERIFIED**, same machine. **Another machine: BLOCKED** |
| Audit log rotation | One chain over every file. None is deleted | Edits, swaps, cuts, missing files, kills and four processes at once | **VERIFIED** |
| Configuration checks, cleanup, shutdown and restart | New settings are checked | Product, resource, deployment and gateway tests | **VERIFIED** for tested cases. Real reboot: **BLOCKED** |
| Redis, locked database, full disk, network, sensor, model, invalid settings and expired certificates or credentials | Expired API keys added | `failure`, `resources`, `test_outbound.py` and `test_mfa.py` | **VERIFIED** as listed in [TEST_REPORTS](TEST_REPORTS.md#3-failures), where some failures are simulated |
| Worker failure | None | Product test only. Workers receive no traffic | **PARTIAL.** Scaling: **NOT IMPLEMENTED** |

## Other areas (§8–§16)

| Area | Change in rc2 | Test or evidence | Status |
|---|---|---|---|
| Performance (§8) | Faster parser. Measured again, including a 30-minute load test | [TEST_REPORTS](TEST_REPORTS.md#4-performance) | **PARTIAL.** One computer, and not a gateway. Real speed and packet loss: **BLOCKED** |
| Scaling and failover (§8) | None | — | **NOT IMPLEMENTED**, and not claimed |
| API and console (§9) | Two-step sign-in, seven response stages, true results, key expiry and anti-spoofing | 32 browser tests, API tests | **PARTIAL.** Chromium only, and no testing with people or screen readers. The *Recovered* and *Failed* labels were not triggered by live events in the browser |
| Docker and Compose (§10) | Alertmanager, two-step sign-in, and guides for each use | `deploy-files`, `deploy-smoke` | **VERIFIED** for the HTTPS stack, and for a gateway container without a real network |
| Kubernetes (§10) | None | Files checked only | **PARTIAL.** Never installed, so **not production-tested** |
| Platforms (§10) | A table of what was tested | [DEPLOYMENT_GUIDE](DEPLOYMENT_GUIDE.md#supported-platforms) | **PARTIAL.** arm64 only |
| Monitoring (§11) | A working dashboard, new metrics and alerts, and Alertmanager | All 16 alerts tested with `promtool`. Three fired, and two of those recovered, through to a local webhook | **VERIFIED** locally. **Your own email, chat or on-call tool: BLOCKED** |
| Tests (§12) | Type checks and live monitoring added. Higher minimums | `summary.json` has each command, exit code, count and skip reason | Checked when the release is built |
| Type checks (§12) | Added for the security, storage, firewall, packet and response code | `types` suite | **PARTIAL.** Other code is not type-checked |
| Documents (§13) | All listed documents written or updated. Settings, the API and AI numbers are tested against the code and results | `test_docs.py` | **PARTIAL.** No outside reader has followed the guides |
| Capstone package (§13) | Report, methods, results, charts and steps to repeat them | [REPRODUCIBILITY_GUIDE](REPRODUCIBILITY_GUIDE.md) | **PARTIAL.** Nobody else has repeated it |
| Scapy (§14) | Removed from the product and image. Still used to develop and test | Image inventory, `test_packet.py` | **VERIFIED** for the image's Python packages. **Legal effect: BLOCKED** |
| Dependencies, licences, SBOM and vulnerability scans (§14) | Inventory of Python, console and Debian packages. The SBOM is saved with the release | `scripts/inventory.py`, release files, scanners | **VERIFIED** as generated. They can be incomplete, and **are not legal clearance** |
| Licence and distribution (§14) | Template and questions | [THIRD_PARTY_NOTICES](../THIRD_PARTY_NOTICES.md) | **BLOCKED** (owner and lawyer) |
| Reproducible builds (§14) | Python versions are pinned | — | **PARTIAL.** Images have not been shown to be identical |
| Signed releases (§14) | None, because there is no real signing key | Checksums only | **BLOCKED** (owner) |
| CI and release workflows | None | Never run on GitHub, because there is no remote | **NOT VERIFIED** (counts as PARTIAL) |
| External validation (§16) | Tools and templates for all nine items. They stay BLOCKED until there is real evidence | `test_validation_kits.py` tests the tools, **not** the evidence | **All nine BLOCKED** |

## Classification

**ISOLATED-LAB VALIDATED.** Enforcement was tested with a real Linux kernel and real packets, and a complete
gateway was tested in isolated network namespaces, with two-step sign-in. This does not include
physical hardware, real networks or long-term use, so it is **not** STAGING CANDIDATE, PRODUCTION
CANDIDATE or PRODUCTION VALIDATED. It also needs every release suite to pass on the released commit.
