# Final delivery report

> **Historical: version 1.2.0.** Some of its conclusions were wrong, including that normal traffic was not
> blocked. See the corrections in [V2_ENGINEERING_AUDIT](V2_ENGINEERING_AUDIT.md#corrections-to-the-v120-reports)
> and the current [FINAL_V2_DELIVERY_REPORT](FINAL_V2_DELIVERY_REPORT.md).

CogniSecure 1.2.0, 30 November 2026.

**CogniSecure is ready for demos, controlled monitoring and isolated lab enforcement. It is not ready to
enforce on a production network.** The AI misclassified 50 of 50 normal lab connections as attacks, so by
default it cannot block anything without approval.

## Inspected

The application, console, model, deployment files, labs, scripts, tests and documentation. The main
application was read closely. Federated learning, reinforcement learning and drift research code was
**not reviewed line by line**. Findings are in the [audit](ENGINEERING_AUDIT.md), which marks what was
reproduced by running it and what was found by reading.

## Fixed

| Severity | Found | Status |
|---|---|---|
| Critical | 13 | Fixed. C13's API side is tested; its Envoy example was only validated |
| High | 22 | 21 addressed. **H10 is open:** scaled workers receive no traffic. They are now marked experimental and left out of normal deployments |
| Medium | 11 | M1–M8 and M10–M11 addressed. **M9 (protocol coverage) is partly open.** `connectors.py` (M6) is still unused, and is documented as not working |

The CI changes (M1) have not been run, because there is no GitHub remote. Testing also found and fixed
problems in the original code and in this work, including live capture that could not read packets,
servers blamed for connections they did not start, and an emergency stop that failed when a package was
broken. See the [release notes](RELEASE_NOTES.md).

## Added

Verified nftables updates, saved state, a keyed audit log, secure sign-in, strict Zero Trust, model
checks, a supervised sensor, one console, guided setup, readiness reports, backup and restore, an
emergency stop, metrics, alerts, hardened deployment files and automated tests.

## Removed

Nothing was deleted from the original archive or Git history.

- **Replaced:** two standalone dashboards, four overlapping lab setups and their start scripts, and old
  operating guides.
- **Removed:** the raw Kubernetes manifest, and the Helm worker and Redis templates.
- **Corrected:** a load-test result that multiplied one worker's speed by ten, and the "provably
  evasion-robust" claim.
- **Moved:** academic documents, to `docs/research/` with a warning.
- **Untracked:** the built console, which is now built when needed.

Unused research modules (`connectors.py`, `xdp_loader.py`, `rl/offline.py`) were kept to avoid removing
features. They are not part of the running product.

## Tested

All 11 validation areas passed on commit `b7d07d3`. That run included 253 product tests (1 more was
skipped), 43 kernel tests, 8 end-to-end tests, 13 deployment file checks and 41 live deployment checks.
**Only documentation changed after that commit.**

| Report | Where |
|---|---|
| Security | [Test reports, section 1](TEST_REPORTS.md#1-security) |
| Enforcement states and failure scenarios | [Section 2](TEST_REPORTS.md#2-firewall-enforcement) |
| State transitions | [Section 3](TEST_REPORTS.md#3-state-transitions) |
| AI and adversarial results | [Section 4](TEST_REPORTS.md#4-ai-detection) |
| Performance and reliability | [Section 5](TEST_REPORTS.md#5-performance-and-reliability) |
| Blocked, missing and incomplete work | [Acceptance report](PRODUCTION_ACCEPTANCE_REPORT.md#requirements-not-fully-met) |

## Install and start

The demo needs Docker and is safe to run on a laptop:

```bash
docker compose build
docker compose run --rm cognisecure python -m ngfw.cli create-user admin
docker compose up -d
```

Open http://localhost:8000. For anything else, start with [Installation](INSTALLATION.md).

## Run all the tests

```bash
make image && make security-test
```

Docker and internet access are needed. Allow about 15–20 minutes, plus downloads. The individual
commands are `make test-image`, `test-security`, `test-enforcement`, `test-e2e`, `test-deploy`,
`validate-deploy`, `audit` and `measure`.

## Release files

In `CogniSecure-backups/`, beside the repository:

| File | Contents |
|---|---|
| `CogniSecure-v1.1.0.zip` and `.sha256` | The original, before any changes. Reference only |
| `CogniSecure-v1.2.0.zip` and `.sha256` | This release, matching Git tag `v1.2.0` |

Check a release from inside that folder with `shasum -a 256 -c CogniSecure-v1.2.0.zip.sha256`. Each ZIP
includes `RELEASE_MANIFEST.json` and `SHA256SUMS`. Each was extracted and every listed file was checked
when it was created. The 1.2.0 manifest also records the test summary.

## Decisions for the team

1. **Choose a licence,** after legal advice about Scapy (GPL-2.0-only). Until then, others have no
   permission to use the code.
2. Choose a private contact for vulnerability reports.
3. Decide whether to collect labelled traffic and retrain the AI.
4. Decide whether older archives outside the repository are still needed. They were not changed.
