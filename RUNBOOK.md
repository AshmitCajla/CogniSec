# CogniSecure runbook (development and demo)

Operations guides for production-like deployments (`TROUBLESHOOTING`, `INCIDENT_RESPONSE`, `BACKUP_AND_RECOVERY`, `MAINTENANCE`)
are in `docs/`. See SETUP §B.

## H. Common failures
| Symptom | Cause / fix |
|---|---|
| `doctor` warns "Console: not built" | Run `make ui` (Node 22) |
| Tests reading `docs/...` fail with FileNotFoundError | `docs/` is not in the public repo. Restore it from `CogniSec-private-docs` (SETUP §B) |
| Many tests skipped by `make test-local` | Expected. Kernel, browser, gateway and lab tests need Linux, Docker or the lab. Use `make test` in Docker |
| `pip install` fails on torch | Use Python 3.12. `make install` adds the CPU PyTorch index |
| Port 8000 in use | Stop the other process. `doctor` reports the port |
| Locked out of the console | `python -m ngfw.cli reset-password --env .env` or `reset-mfa --env .env` |
| Release workflow fails at "invalid tag ghcr.io/Ashm…" | The image name must be lowercase. The tag-triggered Release workflow fails before building anything |
| Firewall blocks traffic you need | `python -m ngfw.cli emergency-stop --env .env`, or else `sudo nft delete table inet cognisecure` |
| `make test-local` on macOS: 6 failures | Known, seen on 2026-12-07 with both requirements.txt and requirements.lock. They are in `test_evasion` (slow password guessing), `test_tls_meta` (split ClientHello), and `test_v2_regressions` (SYN flood ×2 extra RATE_LIMIT, successful connections flagged, duplicate DNS_TUNNEL). GitHub CI on the same tree also fails (13, including tests that need `docs/`). The expected local result with `docs/` restored is **807 passed, 6 failed, 126 skipped** |
| `ruff` reports F401 in `scripts/ai_round4.py` | Known lint debt. Newer ruff flags 2 unused imports (seen on 2026-12-07) |

## I. Usage
- **Console (:8000):** detections, approvals, rules, Zero Trust decisions, incidents and the audit log.
- **CLI:** `python -m ngfw.cli {setup,validate,doctor,run,create-user,reset-password,reset-mfa,audit-verify,backup,restore,emergency-stop,resume}`.
- **Make targets:** `make help` lists them all. The live lab targets (`live-*`) need the isolated lab described in the docs.

## J. Recovery
- **Back up state and the audit log:** `python -m ngfw.cli backup --env .env`. Restore with `restore`.
- **Verify audit integrity:** `python -m ngfw.cli audit-verify --env .env`.
- **Reset a local demo:** stop the server, then delete the `--data` folder (e.g. `data-local/`) and `.env`, and re-run `setup`.
- **Rebuild the environment:** `rm -rf .venv dashboard/node_modules dashboard/dist`, then follow SETUP §C.
- **Release history:**
  - Tags: `v1.2.0`, `v2.0.0-rc1`, `v2.0.0-rc2`.
  - Feature branches: `work/*`, `overhaul/*` and `demo/*`. These were restored on 2026-12-07 and point at the published (rewritten) history.
- **Not in Git, by design:** `.env` and `lab/live/.private/` (session token, console CA). Keep them with your secrets.
