# Test reports

Version 2.0.0-rc2. **Where results are kept:** the exact results for the released commit are in
`RELEASE_MANIFEST.json` in the ZIP, and in the manifest saved beside it. The release tool refuses to
build unless all 18 suites passed on that commit. **This page lists what each suite covers, and at least
how many tests or checks must pass.** To run them all, use `make image && make release-check`.

**Test computer:** Apple M2 Mac, Docker Desktop, Linux 6.12.76 (arm64), Python 3.12.16. Everything except
the source checks and deployment test runs in containers. The kernel, gateway, failure and browser labs
have no network. Scanner results can change as new vulnerabilities are published.

| Suite | Must pass at least | Covers |
|---|---|---|
| Source | 6 checks | The right repository, everything committed, no hidden source files, no unwanted files or personal paths, and every module importing from a fresh clone |
| Product | 600 | Units, API, sign-in, roles, AI, security, evasion, state changes, recovery, deployment settings and documentation |
| Firewall | 53 | A real kernel and real packets |
| Gateway | 26 | A full gateway with two-step sign-in, passive and inline: normal and busy traffic, scans, floods, Slowloris, overload (inline), a sensor crash, and a restore into separate folders |
| Failures | 30 | A real full disk and real Redis outage, locked and damaged databases, a stuck or broken model, backups and certificates |
| Resources | 11 checks | Too little memory, 30% of one CPU, a sudden kill, and a restart |
| Browser | 32 | The real console, API and database in Chromium |
| Performance | 6 | Limits that catch serious slowdowns |
| Deployment files | 15 checks | Docker Compose, Helm and Kubernetes formats, Caddy, Prometheus, Alertmanager and Envoy. Each alert is tested both when it should fire and when it should not |
| Running deployment | 45 checks | The production stack with TLS and two-step sign-in, and the gateway's privileges |
| Live monitoring | 16 checks | Prometheus, Alertmanager and Grafana run with the shipped files. Alerts and their recovery reach a local webhook |
| Type checks | A clean result | Security, storage, firewall, packet and response code |
| Six scanners | A clean result | ruff, Bandit (high severity), pip-audit, npm audit, Gitleaks (files and history) and Trivy (fixable high and critical) |

**How results are judged.** A suite fails if no result was recorded, too few tests passed, a test was skipped
without approval, or a script printed `FAIL` but exited normally. A scanner fails if it did not print its
expected result. **The only approved skip is the CIC-IDS2017 test, because that dataset is not available.**
The test runner has its own tests. Results are PASSED, FAILED, BLOCKED BY ENVIRONMENT, NOT IMPLEMENTED or
NOT VERIFIED. Skipped tests are counted separately.

Earlier runs **failed** many times. These failures found real bugs, which are listed in the
[security assessment](V2_SECURITY_ASSESSMENT.md#vulnerability-register). Errors in the tests themselves were
fixed too.

**The first rc2 release check failed, in two suites.** (1) The overload test got back 2,855 of 3,000 packets, and needs 2,940.
The limit was **not** changed. We measured where packets went, with and without CogniSecure, on an idle and a busy
computer. When idle, none were lost (8 runs). When busy, up to 80% were lost, and **all of them were lost in the test
programs' own receive buffers** (16 runs), with or without CogniSecure. NFQUEUE dropped none. Those
buffers are now larger, and **the test is stricter**: the gateway must lose exactly 0 packets, and the queue must drop
none. (2) The live monitoring suite passed all 16 of its checks, but its minimum had been set to 18 by mistake. The script has
never had 18 checks, so the minimum is now 16. After both changes, every suite was run again.

**One caution:** some tests expected v1.2.0's behaviour and had to change. Two expected slow scans to be missed.
One now requires them to be detected, and the other tests only the short time window. One test's list of
pages open to sensors now includes their new report page. One accepts the new model's single file. **No pass
threshold was lowered to hide a failure.**

## 1. Firewall

Each result was checked with real traffic between isolated network namespaces (`tests/enforcement`).

| State | Evidence |
|---|---|
| ALLOW, MONITOR | Traffic passes. ALLOW never overrides a block. The kernel's log message was not checked |
| BLOCK | TCP, UDP and ICMP on IPv4 and IPv6, for addresses, networks, ports and protocols. Also **fragments** on both, **malformed IPv4 packets**, **already open connections**, reused ports and 60 connections at once |
| RATE_LIMIT | More than 300 of 400 packets returned without a rule, and fewer than 150 with one |
| ISOLATE | Both directions dropped |
| EXPIRED | Removed from the kernel, and traffic returns. The state change is audited |
| ENFORCEMENT_FAILED | Reported when nft fails or access is denied. Operators' changes are undone, and automatic ones are retried |
| EMERGENCY_STOP | All rules are removed, and stay off after a restart. Works from the command line with a broken database and settings. **It also stays on after a restore** (product tests) |
| PENDING_APPROVAL | API, state and browser tests. It has no effect on the kernel until it is approved |
| UNINSPECTED | Sensor reports, AI failures and packet types. **The count was not checked with live packets** |

Also tested: conflicting rules, changes made by other tools, other firewall tables, management networks,
host mode, and two processes sharing rules. **Unknown traffic** passes unless a rule stops it.

| Live gateway test | Passive | Inline |
|---|---|---|
| **240 ordinary connections, 20 at a time, in autonomous mode** | All worked, and nothing was blocked | Same. **v1.2.0: 17 of 240 worked** |
| Set up, scan, alert, block, restart and unblock | Passed | Passed. Shadow-mode decisions are now shown |
| A trusted device scans 100 ports | Never blocked | Never blocked |
| An IPv6 scan | Blocked, with IPv4 still working | Same |
| Light normal traffic | Never blocked | Never blocked |
| Slowloris, on IPv4 and IPv6 | Alert, while the connections are still open | Same |
| An ICMP flood, on IPv4 and IPv6 | Attacker limited. **The victim and ordinary pings are not** | Same. **Both modes failed this test at first, which found two bugs** |
| FIN, NULL and Xmas scans (IPv4) | Alert, never blocked | Same |
| Overload | Not used | Traffic passes, normal users are not blamed, and an alert is raised |
| Restore into a separate installation (same container) | Users, two-step sign-in, the audit log and real blocking all work | Not tested |
| The sensor is killed | The service stops, and existing blocks stay | Same |

## 2. Rules and AI

See [AI_EXPERIMENTS](AI_EXPERIMENTS.md) and [AI_MODEL_VALIDATION](AI_MODEL_VALIDATION.md).

## 3. Failures

"Real" means the failure really happened. "Simulated" means a test made the code report it.

| Failure | How | What happened | Still to test |
|---|---|---|---|
| Database locked | Real | Rules stay in force, and new ones are saved later | — |
| Database damaged | Real | The service will not start, and the file is not changed | — |
| Redis stopped or killed | Real server | Rules stay. Deletions and the emergency stop hold. Access decisions fail | A Redis cluster |
| Sensor killed (tcpdump or NFQUEUE) | Real | The service stops with an error. Existing blocks stay | A network card failing |
| nft fails | Simulated | Reported as failed, never as a block | — |
| nft access denied | Real | Same | — |
| Model changed or missing | Real files | Refused before loading | — |
| Model error | Simulated | *Uninspected*, and the rules still work | — |
| Model stuck | Simulated | Readiness fails, but rules still expire | There is no scoring time limit |
| Worker batch fails | Simulated | The batch is kept. (Workers are not supported) | — |
| API slow or unavailable | Real test server | Packets do not wait. Flows are retried, and losses are counted | Long outages |
| **Disk full** | **Real 2 MB disk** | Records wait, in order and with no copies. No partial backup is left. **Readiness with a full disk: simulated** | A full disk on a real server |
| Too little memory (120 MB) | Real limit | It stops with an error, and never says it is ready | Memory shortage after hours of use |
| 30% of one CPU | Real limit | Every batch was accepted, the slowest health check took 0.1 s, and it recovered. **Overload refusal was not needed, so it was not tested live.** It has product tests | Higher load |
| Sudden kill | Real | The rule, emergency stop and audit log are intact | Power failure |
| Service or container restart | Real | Blocks stay during a service restart. A container restart takes under 30 s to stop, and then it becomes ready again | A real reboot |
| Invalid settings | Real | It will not start, and names the setting | — |
| Damaged or malicious backup | Real files | Refused, and nothing changes | — |
| **Restore killed at every file step** | Real kills | Either complete, or CogniSecure refuses to start until it is run again. The emergency stop stays on | A real power failure |
| **Database upgrade killed** | Real kill | The database is unchanged, and the upgrade works next time | — |
| **Audit rotation killed** | Real kills at three points | No records are lost, and the chain is valid | — |
| **Playbook killed partway** | Real kill | Shown as *interrupted*, and its rule is still there | — |
| **Expired API key, and expired or old two-step codes** | Changed time or saved date | Refused | — |
| **Inline overload** | Real packets and a low limit | Extra packets pass and are counted. Blocks still apply | Real hardware |
| TLS certificate expired | Real certificates | Warnings start 21 days before, then readiness fails. Expired certificates from servers we connect to are refused | Automatic renewal |

[What happens in each mode](NETWORK_DEPLOYMENT.md#what-happens-when-something-fails) lists the effects and how
to recover.

## 4. Performance

`measurements.json` is from commit `2660553` on the test computer. The load test took exactly 1,800 seconds
of real time, and the computer did not sleep. After that commit, the product code did not change. **Speeds on your
hardware will differ. These are not gateway results.**

| Measurement | Result |
|---|---|
| **30 minutes of steady load** | 356,300 flows at 198 a second. **No failures.** Batches of 100: median 63 ms, 99th percentile 236 ms |
| Memory during that test | 491 MB at the start, 657 MB at 5 minutes and 672 MB at the end. **It grew 10.7 MB in the second half, so growth over days is unknown** |
| Highest measured speed | 2,539 flows a second with one client, and 2,433 with eight (batches of 100) |
| One flow at a time | 14.6 ms, or about 69 a second |
| Inline parsing and decision, **without the kernel queue** | About **107,000 packets a second** with no rules, and 28,800 with 100. One core. **Real gateway speed and packet loss were not measured: BLOCKED** |
| Add a rule and confirm it in the kernel | Median 30 ms with 10 rules, 34 ms with 100, and 78 ms with 1,000 |
| Console requests (median) | 2–10 ms. The slowest 1% of device lists took 56 ms or more |

**rc1 and rc2 compared.** These speeds were lower than the ones first published for rc1 (3,458 flows a second), so both
versions were measured in turn, twice each (`measurements-comparison.json`):

| | rc1 | rc2 |
|---|---|---|
| Flows a second, batches of 100, one client | 2,615 and 2,683 | 2,648 and 2,610 |
| The same, with eight clients | 2,453 and 2,402 | 2,424 and 2,400 |
| Inline packets a second, no rules | 15,537 and 15,407 | **120,225 and 121,166** |
| Inline packets a second, 100 rules | 11,018 and 10,957 | **31,665 and 31,746** |

**Flow speed has not changed.** The first rc1 results came from a faster state of the same computer, so do not
compare results from different days. The inline steps are about 7.8 times faster with no rules and 2.9 times faster with 100,
mainly because of the new parser.

**By default, only 8,000 packets a second are inspected** (`NGFW_INLINE_MAX_PPS`). This is deliberately far below these results, because
they leave out the kernel queue and other work. With full-size packets, 8,000 a second is
roughly 96 Mbit/s of inspected traffic, and small packets carry far less. The rest passes uninspected and raises an alert. Only raise the limit after
testing on your own hardware.

## 5. Console

32 tests in Chromium use the real API. They cover every page in all three roles; signing in and out; two-step sign-in, from setup to reset, including when it is required; response stages;
ended sessions; firewall rules (including cancelled, invalid and undone changes); typed confirmation of an
emergency stop; devices; alerts and timelines; Zero Trust; automation; approvals; audit and backup
downloads; users and keys; hidden secrets; loading, outages, old data and recovery; failed changes; harmful
text; phone, tablet and desktop layouts; themes; and keyboard use. Automated accessibility checks (axe)
found no serious or critical problems in either theme.

**Not tested:** other browsers, screen readers, real users, and some controls: the simulator, threat
intelligence refresh, changing your own password, and undoing a playbook's rules.

## 6. Security

See [V2_SECURITY_ASSESSMENT](V2_SECURITY_ASSESSMENT.md).
