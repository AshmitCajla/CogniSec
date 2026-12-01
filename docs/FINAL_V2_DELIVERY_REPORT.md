# CogniSecure v2 delivery report

**Version 2.0.0-rc2, December 2026**

> ## ISOLATED-LAB VALIDATED — PRODUCTION VALIDATION INCOMPLETE
>
> This is a release candidate. **2.0.0 has not been released,** because the licence decision blocks it and
> some acceptance requirements are not met.

## 1. What was inspected

The code, data, models, tests, deployment files, settings and documents. How traffic reaches each decision was
checked by running code, not only by reading it. The [audit](V2_ENGINEERING_AUDIT.md) has 30 findings,
and the most serious were reproduced on version 1.2.0 before anything changed. Supporting research code, such
as federated learning, XDP and Wi-Fi, was not reviewed line by line.

## rc2 in short

Sections 2 to 4 describe the work from version 1.2.0 to rc1. This section covers rc2.

| Area | Result |
|---|---|
| **Fixed** | Pings could stop rc1's passive service. Undo could delete other rules. Playbooks could wrongly report success. Redirects could receive tokens. An interrupted restore could leave an empty database |
| **Added** | Two-step sign-in, our own packet parser instead of Scapy, overload protection, anti-spoofing, new flood and scan rules, database upgrades, audit rotation, API key expiry, live alert tests, response stages and validation tools |
| **AI** | Seven completely new attack tools: **49.1%** detected on average (shared address), and none from three. A candidate reached 52.0%, but did not meet the rule for replacing the model. **AI blocking stays off** |
| **Still blocked** | Real hardware and networks, 14 days of use, a penetration test, another machine, an identity provider, production traffic and the licence |

See the [release notes](RELEASE_NOTES.md), [acceptance matrix](ACCEPTANCE_MATRIX.md) and
[known issues](KNOWN_ISSUES.md).

## 2. What was fixed

- **Normal users were blocked** by inline rules. On a live gateway, 17 of 240 ordinary connections worked.
  Now all 240 do.
- Connection pools were treated as brute force, and trusted devices could be blocked.
- Unvalidated AI scores ended access sessions. Restoring a backup cancelled an emergency stop and revived
  ended sessions. People could approve their own requests.
- Packets waited for the API, flows were lost silently, and inline decisions were not audited.
- More problems were found by the new tests, including one that broke the console's live feed. See the
  [vulnerability register](V2_SECURITY_ASSESSMENT.md#vulnerability-register).

## 3. What is new

- A traffic model trained on real packets, a packet lab, and a shared feature extractor.
- Alerts for slow TCP and UDP scans, unusual service logins and DNS tunnels.
- Defined, audited states. The audit log also records each AI decision's model version, and flagged flows'
  inputs.
- A 14-section console with investigation timelines. Scheduled backups, plus warnings about disk space and
  certificates.
- Browser, failure, low-resource, evasion, performance and deployment tests. One strict test runner, and
  releases that need every suite to pass on the same commit.
- A capstone report, charts drawn from saved results, and a guide to repeating the experiments.

## 4. What was removed

The old test script (replaced by the new runner), and the second flow extractor (PCAP import now uses the
live one). The older ensemble stays for the demo and research. The round 1 model is **not shipped**,
because it relied on a shortcut. Its results are kept. No datasets, older reports or release archives
were deleted. The 1.2.0 delivery report was renamed. Nine faulty lab recordings, made by this work before
any dataset was built, were deleted.

## 5–9. Test results

The exact results are in `RELEASE_MANIFEST.json` inside the ZIP. **The release tool only builds a ZIP if all
18 suites passed on the same commit.** Details: [TEST_REPORTS](TEST_REPORTS.md).

| Area | Result |
|---|---|
| **5. Security** | Every HTTP route, all roles, XSS in a real browser, CSRF, two-step sign-in, redirects, injection, tampering, TLS, type checks and six scanners. **No penetration test** |
| **6. Enforcement** | Real kernel and packets, including fragments, malformed IPv4 packets and open connections. Live gateway tests, passive and inline |
| **7. AI (round 2)** | With the attacker on a normal user's address: 98.7% recall for known tools, **62.6% for new ones** (averaged over tools), and **0% for Slowloris and OpenSSH-client brute force**. One real capture: 0.008% false alarms (v1.2.0: 27.2%). **Expect different results on other networks.** The deep ensemble did not beat simple models |
| Rules (rc2) | 36 earlier lab sessions: **170 of 190** attack runs caught (rc1: 165). Ten new sessions: **52 of 70**. No normal users affected in either, and 0 decisions on 1.16 million real packets |
| Rules (rc1) | Over 36 lab sessions: normal users wrongly affected 300 → **0** (counted once per session), and attack runs caught 139 → **165** of 190. On 1.16 million real packets, block and limit decisions 6,605 → **0**. **Worse:** Slowloris 4 of 8 → 0, and OpenSSH client 8 of 8 → 7 |
| **8. Failures** | Real full disk, Redis outage, locked database, low memory and CPU, and sudden kill, plus simulated model and nft failures |
| **9. Performance** | 30 minutes at 198 flows a second without failures. Up to about 2,500 flows a second (the same as rc1 in a side-by-side test). About 28,800 packets a second inline with 100 rules, **without the kernel queue**. Not gateway results |

## 10. What is blocked or unfinished

| Item | Status |
|---|---|
| **Licence** | **BLOCKED:** needs the owner and legal advice. **Blocks distribution and 2.0.0** |
| Recovery on another machine; alerts to your own tools; signing; a private security contact | **BLOCKED:** need your equipment, accounts or decisions |
| Real hardware, a real network, real reboots and use over days | **BLOCKED:** needs your equipment and permission |
| Penetration test; real identity provider | **BLOCKED:** needs outside help and a test account |
| UNSW-NB15 | **BLOCKED:** you approved it, but the environment's security review refused the automated method. Download it in a browser |
| CIC-IDS2017 | **BLOCKED:** its form needs your personal details. It was not bypassed |
| GPU, XDP and Wi-Fi access point | **BLOCKED:** no hardware |
| Kubernetes cluster, and GitHub workflows | **NOT VERIFIED:** files were checked, but not installed or run |
| Detection of Slow POST and floods inside one flow; TLS and QUIC analysis | **NOT IMPLEMENTED.** Encrypted DNS cannot be read |
| Scaling, failover, passkeys, console sign-in with OIDC, and self-service password reset | **NOT IMPLEMENTED** |

See the [acceptance report](PRODUCTION_ACCEPTANCE_REPORT.md) for the full list.

## 11. Where it can be used

Research, teaching, demos and isolated labs. Also **supervised, passive evaluation** on a network that you are
allowed to monitor, with enforcement off. We tested one Linux 6.12 (arm64) server in Docker Desktop. **Do
not use it to enforce anything on a staging or production network.**

## 12. Install and run

Demo, from the `cognisecure-ngfw` folder:

```bash
docker compose build
```
```bash
docker compose run --rm cognisecure python -m ngfw.cli create-user admin
```
```bash
docker compose up -d
```

Then open http://localhost:8000. The demo uses simulated traffic **and the older demo model**. For a network,
see [INSTALLATION](INSTALLATION.md).

## 13. Run every test

```bash
make image
```
```bash
make release-check
```

This takes about 45 minutes, plus downloads the first time. It needs Docker and about 15 GB of free disk
space. Exit code 0 means everything passed, 1 means something failed, and 3 means something was blocked,
which is not a pass. `make help` lists the smaller test groups. To repeat the AI experiments, see the
[reproducibility guide](REPRODUCIBILITY_GUIDE.md).

## 14. Release files

Everything is in `CogniSecure-backups`, **beside the repository folder**. Each ZIP has a `.sha256` file.

| File | What it is |
|---|---|
| `CogniSecure-v2.0.0-rc2.zip`, its manifest and its SBOM | This release candidate. Each file in the ZIP is checked after extraction |
| `CogniSecure-v2.0.0-rc1.zip` and its manifest | The previous release candidate. **Do not use it for passive monitoring.** See [KNOWN_ISSUES](KNOWN_ISSUES.md) |
| `CogniSecure-v2.0.0-rc1-history.bundle` | Full Git history up to rc1 (restore tested) |
| `CogniSecure-v1.2.0.zip` | Previous release. **Do not use its inline enforcement** |
| `CogniSecure-v1.2.0-history.bundle` | Full Git history before version 2 (restore tested) |
| `CogniSecure-v1.1.0.zip` | The original, for reference. **Do not use it on a real network** |

This work is on the branch `overhaul/v2.0.0-final`. The `v2.0.0-rc2` tag is only created if the release check
passes. `master` points to rc1. Nothing was pushed, and there is no remote. **The
`v2.0.0` archive and tag do not exist.**

## 15. Are the production requirements met?

*(The counts below are from rc1's 17-item list. For rc2, use the [acceptance matrix](ACCEPTANCE_MATRIX.md).)*

**No.** Of the 17 items in the definition of done, 8 are met (some only in the lab, or only for known
problems), 2 mostly, 4 partly, 1 is not met (testing the AI on representative data), 1 is checked when
the release is built, and 1 is blocked (your hardware and network).

Release 2.0.0 only after a licence is chosen and the requirements for its intended use are met. A research
release could need less than a production one, but **neither should be called production-ready until the
acceptance report supports it.**

> ## ISOLATED-LAB VALIDATED — PRODUCTION VALIDATION INCOMPLETE
