# Engineering progress

Working branch: `overhaul/v1.2.0`. Findings and IDs: [ENGINEERING_AUDIT.md](ENGINEERING_AUDIT.md).
Original snapshot: `../CogniSecure-backups/CogniSecure-v1.1.0.zip` (outside this repository).

## Done and tested

| Findings | Change | Evidence |
|---|---|---|
| C1, C5, C6, C7, C8, H9, H8 (kernel rules only) | Validated rules; atomic, verified nftables reconciliation; management lockout protection; drift repair | `scripts/enforcement_lab.sh`: 41 passed, run twice, real packets on Linux 6.12 |

Regression suite on macOS: 67 passed, 42 skipped (41 need the kernel lab, 1 needs CIC-IDS2017).

## Next

1. One safety gate for automated rules (C9, H17); approvals (C10); housekeeping loop (C11).
2. Persistent state and keyed audit (H4-H7).
3. Authentication on every route, sessions, lockout (C2-C4, C13, H1-H3).
4. Everything else in the audit's fix order.
