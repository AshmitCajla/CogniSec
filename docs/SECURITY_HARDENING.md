# Security hardening

What each control does and how it was tested. `make release-check` runs all the automated tests. For the
version 2 findings and full risk list, see [V2_SECURITY_ASSESSMENT](V2_SECURITY_ASSESSMENT.md). Results:
[TEST_REPORTS](TEST_REPORTS.md).

| Area | Control | Tested by |
|---|---|---|
| Authentication | Deny by default, including unknown paths; every route is checked automatically | `test_every_route_needs_credentials` |
| Tokens | Forged, expired, altered, unsigned and session-less tokens are refused | `test_published_secret_and_tampered_tokens_fail` |
| Sessions | Kept on the server; end on logout, password change, demotion or disabling; idle and total limits | `tests/auth/` |
| Open event streams | Close when the session ends | `test_open_websocket_closes_when_session_is_revoked` |
| Two-step sign-in | Codes work once, even across processes. Secrets are encrypted and tied to the user. Wrong codes lock the account, and a missing key fails closed. Required users can do nothing else first | `tests/auth/test_mfa.py`, browser, gateway and deployment tests |
| API keys | Optional expiry and revocation. Expired keys are refused | `test_an_expired_key_…` |
| Passwords | bcrypt, length rules, lockout, and rate limits that headers cannot bypass | `test_lockout_and_rate_limit_...` |
| Authorisation | Roles checked on the server; tested for each role and all 28 admin-only routes | `test_each_role_on_every_route`, `ADMIN_ONLY` |
| CSRF | SameSite=Strict cookie, plus a custom header for changes | `test_cookie_needs_csrf_header_and_is_hardened` |
| XSS | React escaping, no `innerHTML`, and a content security policy | `test_untrusted_text_is_shown_as_text` (real browser) |
| Clickjacking, CORS, WebSocket origin | Blocked by default | `test_headers_cors_...`, `test_websocket_...` |
| Command injection | Addresses are parsed; attacks are run against a real kernel | `test_injection_and_match_all_are_refused` |
| SQL injection | Parameterised queries only | `test_sqlite_survives_restart_...` |
| tcpdump options | Interface names are checked, and filters cannot become options | `test_capture_interface_cannot_inject_options` |
| Path traversal | Backup names, backup contents and static files | `test_operations.py`, `test_path_traversal_is_not_served` |
| Bad input | Malformed, infinite, oversized and chunked requests; errors do not repeat the input | `test_malformed_bodies_...`, `test_oversized_...` |
| SSRF | Requests go only to addresses set by the operator, never to ones in requests. Redirects and other address types are refused, and replies are limited in size | `tests/security/test_outbound.py` (real redirecting server) |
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

| Trusted devices | No automated rule or playbook can act on them, in passive or inline mode | `test_v4_…`, `test_v13_…` |
| AI limits | By default, verdicts cannot block or end sessions | `test_ai_verdicts_do_not_block_…`, `test_v5_…` |
| Temporary access | Nobody can approve their own request | `test_v11_…` |
| Restoring backups | Ends all access, and keeps an active emergency stop | `test_v6_…` |
| Database upgrades and restores | Copied first. Stopped partway, nothing changes or CogniSecure refuses to start | `tests/recovery/test_data_safety.py` |
| Audit log rotation | One chain over every file. Edited, swapped, cut or missing files are detected | `tests/recovery/test_data_safety.py` |
| Responses | Incomplete ones are never called complete. Undo never removes earlier rules | `tests/unit/test_soar.py` |
| Sensor reports | Strictly checked, from sensor keys only. Reports of floods can create limited rules, within the guardrails | `test_bad_sensor_reports_…`, `test_people_cannot_forge_…` |
| Missing evidence | Blocks a release | `tests/unit/test_runner.py` |

The remaining risks are listed in the
[security assessment](V2_SECURITY_ASSESSMENT.md#remaining-risks).
