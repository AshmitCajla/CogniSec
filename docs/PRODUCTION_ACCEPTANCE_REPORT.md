# Production acceptance report

Version 1.2.0, 30 November 2026. Evidence: [TEST_REPORTS](TEST_REPORTS.md).

## Decision

| Use | Decision |
|---|---|
| Demo, teaching and evaluation | **Accepted** |
| Monitoring in a controlled environment | **Accepted, with limits:** review AI alerts as suggestions |
| Enforcement in an isolated lab | **Accepted** |
| Enforcement on a production network | **Not accepted.** Complete the actions below first |
| Letting the AI block traffic by itself | **Not accepted.** It misclassified 50 of 50 normal lab connections |

VERIFIED means the stated scope was tested and passed. It does not mean free from defects.
PARTIAL means that important parts have not been tested. BLOCKED means it cannot be tested here.

| # | Dimension | Status | Evidence and results | Limits and remaining actions |
|---|---|---|---|---|
| 1 | Functional correctness | **PARTIAL** | 253 product, 43 kernel and 8 end-to-end tests passed | Some console controls were not clicked, and some API success paths lack tests. Add browser tests |
| 2 | Security | **PARTIAL** | All 1.1 exploits fixed and tested; scans passed | No independent penetration test or MFA. Arrange a test |
| 3 | Firewall enforcement | **VERIFIED** (isolated Linux 6.12 lab) | Real packets for each rule action, expiry, conflicts, failures, recovery and lockout protection | **Physical hardware: BLOCKED.** Fails open |
| 4 | AI detection | **PARTIAL: not accurate enough to act alone** | Recall 99.5% on synthetic traffic; **50 of 50 normal live connections misclassified** | Collect labelled traffic from your network, retrain and test again |
| 5 | Network compatibility | **PARTIAL** | IPv4 and IPv6, TCP, UDP and ICMP blocking, gateway, host and NFQUEUE | Physical network cards, VLANs, Wi-Fi and other kernels not tested. Live capture adds no DNS, TLS or QUIC details |
| 6 | Performance | **PARTIAL** | Measured in one setup; results varied by up to 2x | Gateway throughput, latency and packet loss not measured. Measure on your hardware |
| 7 | Scalability | **NOT IMPLEMENTED** | One node only | Workers receive no traffic. Needs a new design |
| 8 | Availability | **PARTIAL** | Crash and restart tested; blocks remain | No failover. Reboot and state-storage failure were simulated. No long or overload tests |
| 9 | Observability | **PARTIAL** | Metrics, readiness, audit and log tests passed; every alert uses an exported metric | Prometheus and Grafana were not run, and no alert was delivered. Connect and test Alertmanager |
| 10 | Deployment simplicity | **PARTIAL** | Setup, 13 file checks and 41 live checks passed | Kubernetes (no cluster), intel image and native Linux were not tested. Ask a new user to follow the guides |
| 11 | Console usability | **PARTIAL** | 10 pages and the main workflows checked by hand | No user or screen-reader testing. See section 6 of the test reports |
| 12 | Documentation | **PARTIAL** | Links, headings, commands, files, settings and API reference are tested | No one outside the project has followed the guides |
| 13 | Maintainability | **PARTIAL** | Tests, pinned packages, static checks and one entry point | CI and release workflows not run (no GitHub remote). Research modules not reviewed line by line |
| 14 | Backup and recovery | **VERIFIED** (SQLite, same machine) | Backup, restore after changes, damaged and malicious archives, emergency stop | Restoring on another machine, in Docker, and from Redis not tested |

## Before production enforcement

1. **Validate or replace the AI model** using labelled traffic from your network, or leave
   `NGFW_ML_ENFORCE=0`.
2. Arrange an **independent penetration test** and fix its findings.
3. Test on **your own gateway hardware**: throughput, delay, packet loss, real reboots and a week or more
   of continuous use.
4. Decide whether **fail-open** is acceptable. If not, add your own default-deny rules and failover.
5. Connect alerts to people, and forward audit events to a SIEM. Test both.
6. Restrict who can reach the console, and require MFA through a VPN.
7. Restore a backup on a different machine.
8. **Choose a licence,** after legal advice about Scapy's GPL-2.0-only licence.
9. Set up a private way to report vulnerabilities.

## Requirements not fully met

| Requirement | Status |
|---|---|
| Scale-out workers and distributed operation | **NOT IMPLEMENTED.** Shared state was checked only in small tests |
| DNS parsing and live TLS or QUIC metadata | **NOT IMPLEMENTED.** TLS details come only from capture files and external collectors. QUIC is assumed from UDP port 443 |
| Active device discovery and identification | **PARTIAL.** Devices are found passively by address, without names, types or operating systems |
| Zero Trust in real network traffic | **PARTIAL.** Access decisions and their API are tested, but the Envoy example was only validated. No packet test covers segmentation (`NGFW_SEGMENTATION=enforce`) |
| Role, resource and segmentation editing in the console | **NOT IMPLEMENTED.** Edit `config/policy.yaml` |
| Playbook editing, manual retry and saved incident history | **NOT IMPLEMENTED.** Failed firewall rules are retried automatically; other failed steps are not. Alert investigations and approvals are saved |
| Every playbook action | **PARTIAL.** Some were tested directly, not each step, failure and undo. Undo covers firewall rules only |
| Model training or deployment in the console | **NOT IMPLEMENTED** on purpose. Training history is limited to the latest run |
| Updates, configuration changes and full logs in the console | **NOT IMPLEMENTED.** Use the command line. The console shows recent logs and read-only settings |
| Web-based setup wizard | **NOT IMPLEMENTED.** Setup is guided on the command line |
| Self-service password reset and MFA for local accounts | **NOT IMPLEMENTED** |
| Scheduled backups and log rotation | **NOT IMPLEMENTED** as built-in features. The backup guide includes a cron example |
| Database migrations | **PARTIAL.** There is only one format so far, and incompatible backups are refused |
| Capture and NFQUEUE at high traffic volume | **NOT TESTED** |
| GPU, XDP, Wi-Fi access point, public datasets | **BLOCKED** (not available here) |
| Signed release files | **PARTIAL.** Releases have checksums. Image signing is configured but was not run |
| SBOM | **PARTIAL.** `make sbom` is provided but was not run for this release |
| Screenshots and beginner-friendly guides | **PARTIAL.** There is one screenshot, and no outside user has tested the guides |
