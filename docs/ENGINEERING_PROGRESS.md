# Engineering progress

Working branch: `overhaul/v1.2.0`. Findings and IDs: [ENGINEERING_AUDIT.md](ENGINEERING_AUDIT.md).
Original snapshot: `../CogniSecure-backups/CogniSecure-v1.1.0.zip` (outside this repository).

## Done and tested

| Findings | Change |
|---|---|
| C1, C5-C8, H9, H8 (kernel) | Validated rules; atomic, verified nftables reconciliation; lockout protection; drift repair |
| C9, C10, C11, H17, M4 | One safety gate for automated actions; one-time approvals; housekeeping independent of the simulator |
| C2-C4, C13 (API side), H1-H3 | Deny-by-default API, server-side sessions, lockout, CSRF protection, strict Zero Trust |
| H4, H5, H7 | Audited changes; keyed audit chain with head file; SQLite state |
| H13, H14, H15, H16, H8 (parsers), H10 (message loss only), H12, H18, H19 | Correct live features; model manifest; locking and bounds. NFQUEUE glue and ONNX engine changes are **not yet run live** |
| M2, M3 | Image bundles a verified model; pinned dependencies; `.dockerignore` |
| New | PCAP port reuse lost flows; `python-jose`/`ecdsa` had known vulnerabilities with no fix, replaced by PyJWT |

| Evidence | Result |
|---|---|
| `scripts/enforcement_lab.sh` (real packets, Linux 6.12) | 41 passed |
| Suite inside the product image, pinned versions, no network | 179 passed, 1 skipped (CIC-IDS2017 absent) |
| Redis, two nodes: shared rules, expiry sweep, single approval | passed (manual script) |
| `pip-audit` on `requirements.lock`; `npm audit --omit=dev` | 0 known vulnerabilities |
| Wrong inline features, synthetic data, seed 20261130, n=6000 | missed attacks 14 -> 120; now fixed |

## Open

- H10: nothing publishes to the bus, so scaled workers stay idle. Not production functionality.
- H6, H11, H20-H22, C12, C13 (Envoy config), M1, M5-M11, build-tool npm advisories.
- Live end-to-end test of capture, NFQUEUE and API together.

## Next exact actions

1. Single console in `dashboard/src`; remove `attack-demo.html` and `admin-console.html` once replaced.
2. `ngfw/cli.py`: setup, validate, doctor, backup, restore, emergency-disable.
3. Compose, Helm, k8s, Envoy and lab defaults; live gateway test; performance measurements.
4. Documentation set, acceptance reports, cleanup, v1.2.0 ZIP and tag.
