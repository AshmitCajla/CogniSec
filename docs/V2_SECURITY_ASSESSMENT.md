# Version 2 security assessment

Version 2.0.0-rc1, 1 December 2026. This is the team's own assessment. **Scanners and our own tests do
not replace an independent penetration test, and none has been done.** Each control's test is listed in
[SECURITY_HARDENING](SECURITY_HARDENING.md), and results are in [TEST_REPORTS](TEST_REPORTS.md).

## Summary

There are no known open critical vulnerabilities. Version 1.2.0 passed all of its tests, yet this review
still found **7 critical and 13 high-severity problems** in it. More problems probably remain, which is
the main reason why this version is not called production-ready.

## Vulnerability register

Details, causes and steps to reproduce are in [V2_ENGINEERING_AUDIT](V2_ENGINEERING_AUDIT.md).

| ID | Severity | Problem in 1.2.0 | Status | Test |
|---|---|---|---|---|
| V1, V2 | Critical | Inline mode blocked normal users | Fixed | `test_busy_browsing_is_never_blocked` (real packets), `test_v1_…`, `test_v2_…` |
| V3 | Critical | Pooled connections treated as brute force | Fixed | `test_v3_…` |
| V4, V13 | Critical, high | Trusted devices could be blocked | Fixed | `test_v4_…`, `test_v13_…`, `test_trusted_device_…` (real packets) |
| V5 | Critical | Unvalidated AI scores ended access sessions | Fixed | `test_v5_…`, `test_ai_verdicts_do_not_block_…` |
| V6 | Critical | Restoring a backup cancelled an emergency stop | Fixed | `test_v6_…` |
| V10 | High | Restoring a backup revived ended sessions | Fixed | `test_v6_v10_…` |
| V11 | High | People could approve their own access requests | Fixed | `test_v11_…` |
| V12 | High | Device health checks never expired | Fixed | `test_v12_…` |
| V8, V9 | High | Packets waited for the API, and flows were lost | Fixed | `test_v8_…`, `test_v9_…` |
| V17, V18 | High | Inline blocks were not audited, and uninspected traffic was not counted | Fixed | `test_v17_…`, `test_v18_…` |
| V7, V14–V16 | Critical, high | Unreliable AI data and tests | Fixed. Limits are in [AI_MODEL_VALIDATION](AI_MODEL_VALIDATION.md) | `tests/ai/` |
| V19 | High | Slow scans were missed | Fixed (alert only). A known evasion is recorded | `test_v19_…` |
| V20 | High | Scale-out workers receive no traffic | **Open.** Not implemented, and not claimed | — |

Found while building version 2:

| Problem | How it was found | Test |
|---|---|---|
| Missing values became `NaN`. This broke the live event feed in browsers, could permanently corrupt behaviour baselines, and could mark flows as encrypted. 1.2.0 was affected | Browser tests | `test_flows_with_different_fields_…` |
| The API removed two model inputs, so live inputs differed from training inputs. Never released | A stronger test with TCP options | `test_the_api_passes_through_…`, `test_pcap_live_and_api_…` |
| If the disk was full, a failed audit write could leave an applied rule unrecorded. 1.2.0 was affected | Code review | `tests/failure/test_storage.py` |
| My first fix for that could write one record many times. Never released | **A test with a real full disk**, after a simulated one passed | `test_a_failed_head_update_…`, `test_a_real_full_disk` |
| A stuck model stopped rules from expiring. 1.2.0 was affected | Code review | `test_a_stuck_model_…` |
| Rules that expired were not audited. 1.2.0 was affected | Review of the state model | `tests/state_transitions/` |
| Container logs had no size limit. 1.2.0 was affected | Deployment tests | `test_container_logs_…` |
| Two source files were missing from Git. Never released | Checking a commit | `scripts/check_source.sh` |

## What was tested

| Area | Result |
|---|---|
| **Authentication:** missing, wrong, expired, revoked and altered credentials; unsigned tokens; logout; idle and total timeouts; lockout; password changes; last administrator | Tested |
| Session rotation | **Partial.** Each sign-in creates a new session, so a session cannot be fixed in advance. Active sessions are not replaced during use |
| Concurrent sessions | Allowed, with no limit. Changing a password, role or status ends all of a user's sessions (tested) |
| Password reset | Administrators can reset passwords (tested). **Self-service reset: not implemented** |
| **Authorisation:** every HTTP route for collectors and viewers, and all 28 admin-only routes for analysts. Also direct API calls from a browser as a viewer | Tested |
| Access to other users' data | There are no private per-user records in the API. Changing accounts is for administrators, except that users can change their own password |
| Sensor keys | Can only send flows and sensor reports. Reports are checked strictly, cannot come from people, and cannot change rules |
| **XSS:** script and image payloads in rule reasons, usernames and flow IDs, in a real browser | Tested: shown as text, and no script ran |
| **CSRF** and cookies | Tested, including `HttpOnly` and `SameSite` in a browser. Scripts cannot read the session |
| Command injection | Tested with nftables and tcpdump inputs, against a real kernel |
| SQL injection | Every query uses parameters, and SQL-like addresses are refused. **Other fields were not attacked** |
| Path traversal, unsafe archives, oversized and chunked requests, malformed input, CORS, WebSocket access and rate-limit bypass | Tested |
| File uploads | The API accepts no files. Backup archives are opened only from the command line, and are checked first |
| SSRF | Request data never sets a destination. **Not attacked** |
| Request smuggling | **Not tested.** Caddy is in front of the API in the HTTPS deployments. Uvicorn parses requests |
| Unsafe deserialisation | Model files are verified before unpickling. Dataset files are loaded with pickle turned off |
| Information leaks | Errors do not repeat input, and the console never contains secrets (checked in a browser) |
| **TLS:** versions, certificate chain and hostname; outgoing certificate checks; expiry warnings | Tested. **Automatic renewal: not tested** |
| Secrets: file permissions, key rotation, sign-in redirects, scans of files and Git history | Mostly tested. **Rotation** has automated tests only for `JWT_SECRET` |
| **Denial of service:** limits on memory, sources, handshakes, automatic blocks and request size; load shedding; full disk; too little memory or CPU | Tested. **Large floods on real hardware: not tested** |
| Turning rules against others: replies, reflected SYN-ACKs, and protected, trusted and management addresses | Tested. **Forged addresses can still get others blocked** (a known limit, with a test) |
| Evasion | Tested (`tests/adversarial`). Six known limits, including forged addresses, are also recorded as tests |

Scanners, all required for a release: ruff, Bandit (high severity), pip-audit, npm audit, Gitleaks (files and
history) and Trivy (fixable high and critical). **A scan that did not print its expected result counts as
failed.** Medium and low findings, and vulnerabilities with no fix, do not block a release.

## Remaining risks

| Risk | Level | What to do |
|---|---|---|
| No independent penetration test | **High** | Arrange one before any production use |
| Undiscovered problems: two reviews in a row found critical ones | **High** | Start with monitoring only, in shadow mode |
| Forged addresses can get others blocked | **High** | Use anti-spoofing filters. Mark important systems as protected or trusted |
| Not tested on real hardware or production traffic | **High** | Test on your own gateway |
| Known detection gaps, including Slowloris | **High** | Use other controls, such as web server timeouts |
| Fails open for unblocked traffic, with no failover | **High** for critical networks | Use your own default-deny rules |
| No MFA for local accounts | Medium | Require a VPN with MFA |
| `mfa_passed` is the calling integration's word | Medium | Only connect integrations that check MFA |
| Anyone who can reach the sign-in page can lock an account | Medium | Limit access to it |
| The gateway runs as root, with network privileges | Medium | Use a dedicated machine |
| A stolen sensor key can send false flows, and so cause blocks | Medium | Use one key per sensor |
| Restoring both audit files to an older copy is not detected | Medium | Forward events to a SIEM |
| Audit records waiting in memory are lost if the service stops | Medium | Free disk space before restarting |
| Audit records now include each flagged flow's model inputs | Low | They hold no addresses, but the rest of the record does. Protect the log |
| Base images use tags, and Python packages are not hash-checked | Low | Pin digests and use hash-checked installs |
