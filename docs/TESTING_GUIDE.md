# Testing guide

`scripts/run_tests.py` runs every suite. A suite passes only if its output proves that enough tests ran.
**Missing output, unapproved skips and too few tests are failures. BLOCKED is never a pass.**

```bash
make image
IMAGE=cognisecure/ngfw:2.0.0-rc2 python3 scripts/run_tests.py release-check --out /a/folder/outside/the/repository
```

The output folder gets a full log for each suite, and `summary.json` with each command, exit code, count
and skip reason, and the commit. On a Mac, put `caffeinate -i` first, because sleep ruins timings.

## What each suite proves

| Suite | What is real | What it does not prove |
|---|---|---|
| `product` | The code, on the image's exact package versions | Anything about a real network. **Enforcement is simulated here** |
| `enforcement` | A real Linux kernel, nftables and packets, in isolated network namespaces | Physical network cards or your network |
| `e2e` | The whole installed product: sensor, API, two-step sign-in and kernel. Tested inline and passive, with attacks and normal traffic | The same. Restoring uses a separate folder, **not another machine** |
| `failure`, `resources` | A really full disk, stopped Redis, locked database, low memory and a sudden kill | Failing hardware or a power cut |
| `frontend` | The real console and API in Chromium. Enforcement is simulated | Other browsers, or a full accessibility audit |
| `performance` | Speed limits on this computer | Gateway throughput or packet loss |
| `deploy-files` | Every deployment file is checked with its own tool. Each alert has a case where it must fire and one where it must not | That it runs on Kubernetes |
| `deploy-smoke` | The production Compose stack, with TLS | Your certificates, network or load |
| `monitoring` | Prometheus, Alertmanager and Grafana with the shipped files. Alerts and their recovery reach a local webhook | Delivery to your own email, chat or on-call tool |
| `types`, `lint`, `bandit`, `pip-audit`, `npm-audit`, `secrets`, `image-scan` | Each tool's own checks on the date they ran | That there are no vulnerabilities. Type checks cover the security, storage, firewall, packet and response code |
| `source` | A fresh clone is complete and works | |

All attack traffic stays in containers that have no network. Some labs need `NET_ADMIN`, and the image
scan uses the Docker socket. Use a computer where that is acceptable.

## Quick checks while developing

```bash
python3 -m pytest -q tests/unit tests/auth
```
```bash
make test-local
```

**These are not evidence.** They use your own package versions, and skip every lab.

## When you change something

- Every bug fix needs a test that fails without it. Never delete or weaken a test, or skip one to make it pass.
- When you add tests, raise that suite's minimum in `scripts/run_tests.py`.
- Never use simulated results as proof of enforcement. Test the kernel in `tests/enforcement`.
- For AI changes, commit the plan before recording test data. Never tune on test data. See
  [EXPERIMENTAL_METHODOLOGY](EXPERIMENTAL_METHODOLOGY.md).
- Do not edit a script or test while a lab is using it. Bash reads scripts as they run, so that run is not valid.

**Any commit, even to documents, needs a new release check,** because results count only for the exact
commit that was tested.

## Evidence that needs more than this computer

See [validation/README.md](../validation/README.md).
