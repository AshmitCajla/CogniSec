# Production acceptance report

Version 2.0.0-rc1, 1 December 2026. Evidence: [TEST_REPORTS](TEST_REPORTS.md),
[AI_MODEL_VALIDATION](AI_MODEL_VALIDATION.md) and [V2_SECURITY_ASSESSMENT](V2_SECURITY_ASSESSMENT.md).

## Decision: RESEARCH/DEMO READY. Production validation is incomplete

| Use | Decision |
|---|---|
| Demo, teaching, research and the capstone | **Accepted** |
| Enforcement in an isolated lab | **Accepted** |
| Supervised, passive monitoring with enforcement off, on a network you may monitor | **Accepted for evaluation only.** People must review the alerts |
| Staging or production enforcement, inline or passive | **Not accepted.** See the actions below |
| Letting the AI block by itself | **Not accepted.** It meets one of five requirements, and only on one capture |

**Why not STAGING READY?** It has never run on physical network hardware or a real network. The longest
continuous load test was 30 minutes. No one outside the team has tested its security, and two internal
reviews in a row found critical problems in versions whose tests all passed.

**Supported for evaluation:** one Linux server, or Docker for passive use, running one copy with SQLite.
We tested Linux 6.12 (arm64) in Docker Desktop, with IPv4 and IPv6. **Other systems have not been tested.**
Kubernetes is for passive use only, and has never been installed. Wi-Fi, XDP, GPU and multiple nodes are
not supported.

## Definition of done

| # | Requirement | Status | Evidence, and what is missing |
|---|---|---|---|
| 1 | Critical security problems fixed and tested | **MET** for known problems | Every critical one has a test. There may be more |
| 2 | Sign-in and roles on every sensitive action | **MET** | Every HTTP route is checked automatically |
| 3 | Decisions match real enforcement | **MET in the lab** | Kernel readback and real packets |
| 4 | IPv4 and IPv6 for every claimed feature | **PARTIAL** | Blocking, scans and fragments were tested on both. Malformed packets used IPv4 only. Two flood tools and one scanner option also used only IPv4 |
| 5 | Emergency stop and recovery tested | **MET in the lab** | Broken database and settings, restart, restore, Redis outage and sudden kill. No real reboot |
| 6 | AI tested on representative, unseen data | **NOT MET** | New lab sessions, and one held-out real capture that resembles a training capture |
| 7 | False alarms and missed attacks reported openly | **MET** | Including the failures |
| 8 | Automatic AI enforcement needs proven reliability | **MET** | Off by default, because the requirements are not met. An administrator can still turn it on, against this advice |
| 9 | Failure and recovery checked | **MOSTLY MET** | See the failure table in TEST_REPORTS. Real reboots and hardware faults were not tested |
| 10 | Saved data and backups work from start to finish | **PARTIAL** | Same-machine SQLite tests. Not restored to another machine or in Docker |
| 11 | Console workflows automated | **MOSTLY MET** | 29 browser tests. A few controls are not covered, such as the simulator and threat intelligence refresh |
| 12 | Deployments validated | **PARTIAL** | The running HTTPS stack was tested. Kubernetes files were only checked, and the gateway was not tested on hardware |
| 13 | Dependencies and images reviewed | **MET** for fixable high and critical problems | Lower-severity and unfixable ones are not release blockers |
| 14 | Documentation matches the product | **PARTIAL** | Commands, settings, the API and AI results are tested automatically. No outside reader has followed the guides |
| 15 | Release ZIP checked | **Checked when the release is built** | See the delivery report |
| 16 | Limits are visible | **MET** | In the README, the console, the reports and the release manifest |
| 17 | Hardware and operational tests for the intended site | **BLOCKED** | Needs your hardware and network |

## By area

| Area | Status | Main limits |
|---|---|---|
| Firewall enforcement | **VERIFIED** (isolated Linux 6.12 lab) | Physical hardware: **BLOCKED** |
| Detection rules | **PARTIAL** | Lab traffic and two real captures. Known gaps, including Slowloris |
| AI | **PARTIAL: recommends only** | Poor on some new attacks. Other networks unknown |
| Zero Trust | **PARTIAL** | Decisions, device checks and grants were tested. Not tested with a real proxy or identity provider |
| SOAR | **PARTIAL** | Approvals, rejections, failures, limits and undoing firewall rules were tested, but not each playbook step. Other changes cannot be undone |
| Security | **PARTIAL** | No penetration test or local MFA |
| Reliability | **PARTIAL** | Failures were tested, but the longest load test was 30 minutes |
| Performance | **PARTIAL** | One computer. Real gateway speed, delay and packet loss: **BLOCKED** |
| Backup and recovery | **VERIFIED** (SQLite, same machine) | See item 10 |
| Console | **PARTIAL** | Tested in one browser (Chromium). No testing with users or screen readers |
| Deployment | **PARTIAL** | See item 12 |
| Monitoring | **PARTIAL** | Metrics and their names were tested. Prometheus, Grafana and alert delivery were not run |
| Documentation and tests | **PARTIAL** | CI and release workflows have never run on GitHub |
| Scaling and failover | **NOT IMPLEMENTED** | One server only |

## Before any production use

1. Run **passively, in shadow mode, for at least 14 days** on your network, with people reviewing the alerts.
2. Test on **your gateway hardware:** speed, delay, packet loss, real reboots and at least a week of use.
3. Arrange an **independent penetration test** and fix what it finds.
4. Keep `NGFW_ML_ENFORCE=0` unless new evidence meets all five
   [AI requirements](EXPERIMENTAL_METHODOLOGY.md#requirements-before-the-ai-may-block-by-itself).
5. Decide whether **fail-open** is acceptable. If not, add default-deny rules and failover.
6. Turn on anti-spoofing filters. Protect web servers from Slowloris separately.
7. Restore a backup to another machine, and send audit events and alerts to people elsewhere.
8. Require MFA through a VPN, and limit who can reach the console.
9. **Choose a licence,** after legal advice about Scapy (GPL-2.0-only). **This also blocks the 2.0.0 release.**
10. Set up a private way to report vulnerabilities.

## Not implemented

| What | Note |
|---|---|
| Scaling to several servers, and automatic failover | The worker code is experimental, and nothing sends flows to it |
| TLS and QUIC handshake analysis, and encrypted DNS | Only plain DNS names are analysed |
| Device discovery, identification and enrolment certificates | Devices are found passively. Zero Trust uses the device name that the integration reports, so **it does not prove a device's identity** |
| MFA for local accounts, self-service password reset and a limit on concurrent sessions | Administrators reset passwords |
| Editing policies, playbooks or settings in the console, or replacing models there | Use files and the command line. Restoring and replacing models there are left out on purpose, for safety |
| Automatic audit log rotation | Containers limit their own logs. The audit log needs manual care |
| Database migrations | There is only one format so far. Other formats are refused |
| Signed releases and SBOM | Configured, but not run. Releases have checksums |
