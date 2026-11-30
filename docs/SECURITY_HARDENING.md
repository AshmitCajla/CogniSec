# Security hardening

What each control does and how it was tested. `make security-test` runs all the automated tests except
the Redis check, which was manual. Results: [TEST_REPORTS](TEST_REPORTS.md).

| Area | Control | Tested by |
|---|---|---|
| Authentication | Deny by default, including unknown paths; every route is checked automatically | `test_every_route_needs_credentials` |
| Tokens | Forged, expired, altered, unsigned and session-less tokens are refused | `test_published_secret_and_tampered_tokens_fail` |
| Sessions | Kept on the server; end on logout, password change, demotion or disabling; idle and total limits | `test_api_security.py` |
| Open event streams | Close when the session ends | `test_open_websocket_closes_when_session_is_revoked` |
| Passwords | bcrypt, length rules, lockout, and rate limits that headers cannot bypass | `test_lockout_and_rate_limit_...` |
| Authorisation | Roles checked on the server; tested for each role and all 28 admin-only routes | `test_each_role_on_every_route`, `ADMIN_ONLY` |
| CSRF | SameSite=Strict cookie, plus a custom header for changes | `test_cookie_needs_csrf_header_and_is_hardened` |
| XSS | React escaping, no `innerHTML`, and a content security policy. No live XSS attack was run | Code review; header test |
| Clickjacking, CORS, WebSocket origin | Blocked by default | `test_headers_cors_...`, `test_websocket_...` |
| Command injection | Addresses are parsed; attacks are run against a real kernel | `test_injection_and_match_all_are_refused` |
| SQL injection | Parameterised queries only | `test_sqlite_survives_restart_...` |
| tcpdump options | Interface names are checked, and filters cannot become options | `test_capture_interface_cannot_inject_options` |
| Path traversal | Backup names, backup contents and static files | `test_operations.py`, `test_path_traversal_is_not_served` |
| Bad input | Malformed, infinite, oversized and chunked requests; errors do not repeat the input | `test_malformed_bodies_...`, `test_oversized_...` |
| SSRF | Requests go only to addresses set by the operator, never to ones in requests. No SSRF attack was run | Code review |
| Incoming TLS | TLS 1.2 or newer; certificate and hostname checks; HTTP redirects to HTTPS | `scripts/deploy_smoke.sh` |
| Outgoing TLS | Expired, wrong-host and untrusted certificates are refused before anything is sent (tested for SIEM events) | `test_outbound_tls.py` |
| Secrets | No defaults; owner-only files; never shown in the console, logs or setup output | `test_cli.py`, `deploy_smoke.sh` |
| Audit log | Edits, deletions, reordering, cuts, rewrites without the key, crashes and parallel writers | `test_audit_and_state.py` |
| CSV exports | Spreadsheet formulas are neutralised | `test_csv_export_neutralises_formulas` |
| Model files | Altered, missing, added or replaced files are refused **before** loading | `test_models_and_capture.py` |
| Zero Trust | Claimed roles are ignored; unknown people and unknown devices are denied | `test_claimed_role_is_ignored_...` |
| Responses | Only listed actions can run; approvals work once, even across workers (the two-node Redis test was manual) | `test_rejected_and_executed_...` |
| Containers | Read-only files, few or no privileges, resource limits; non-root except the gateway | `deploy_smoke.sh` |
| Dependencies | Pinned Python and npm packages, vulnerability and image scans | `make audit`, `make security-test` |
| Releases | Checksums, SBOM and test results | `make release` |

## Remaining risks

| Risk | Level | What to do |
|---|---|---|
| The AI misjudges real traffic | **High** | Keep `NGFW_ML_ENFORCE=0` and validate it on your own traffic |
| No independent penetration test | **High** | Arrange one before production use |
| Slow, distributed, fake-source and some no-SYN attacks | **High** | Use other controls too, such as endpoint protection and address filtering |
| Fails open during an outage, and has no failover | **High** for critical networks | Use your own default-deny rules and monitor it |
| No MFA for local accounts | Medium | Require a VPN with MFA |
| Sign-in lockout can be used to lock people out | Medium | Limit who can reach the sign-in page |
| The gateway service runs as root with network privileges | Medium | Use a dedicated machine |
| A stolen collector key can submit fake flows | Medium | Use one key per sensor, and revoke unused keys |
| Deleting both audit files, or restoring older copies, is not detected | Medium | Forward events to a SIEM |
| Audit records are stored as readable text; backups are not encrypted | Medium | Encrypt the disk and backups |
| A very large audit log slows the console | Medium | Plan retention ([Maintenance](MAINTENANCE.md)) |
| Base images use tags, not digests, and Python packages are not hash-checked | Low | Pin image digests and use hash-checked installs |
| Local releases are not signed. The GitHub signing workflow has not been run | Low | Run and check it before publishing |

Bandit reports no high-severity findings. Its medium ones are outgoing requests to configured URLs or
this machine's own API, placeholder addresses in a dataset loader, and the federated-learning research
server, which listens on all interfaces.
