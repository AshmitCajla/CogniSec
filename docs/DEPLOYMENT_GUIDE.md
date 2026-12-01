# Deployment guide

Choose the **lowest-risk** option that meets your need. **No option here is approved for production.** See
the [acceptance report](PRODUCTION_ACCEPTANCE_REPORT.md) for the decision and its evidence.

| | Development or demo | Isolated lab | Passive evaluation |
|---|---|---|---|
| For | Trying it, teaching and coding | Testing real blocking | Watching a network that you are authorised to monitor |
| Traffic | Made up, or recordings | Only between isolated namespaces, test computers or virtual machines | Real, but **never changed** |
| Enforcement | Simulated | Real, **in the lab only** | **Off** (`NGFW_EXECUTE=0`), and in shadow mode |
| Settings | `NGFW_ENV=dev` | `--mode gateway`, with management addresses set | `--mode monitor`, with `NGFW_ENV=prod` |
| Two-step sign-in for administrators | Optional | Required | Required |
| AI | Recommends only, **except the demo, which acts on simulated traffic** | Recommends only | Recommends only |
| Start | [QUICK_START](QUICK_START.md) | Below | [DOCKER](DOCKER_DEPLOYMENT.md), or step 1 of [NETWORK](NETWORK_DEPLOYMENT.md) |

## Isolated lab

The quickest way uses private network namespaces in a container that has **no network at all**. It tests
the kernel, then a full gateway with real packets:

```bash
make image
```
```bash
make enforcement-test e2e-test
```

To use real equipment, follow [NETWORK_DEPLOYMENT](NETWORK_DEPLOYMENT.md), with these extra rules:

1. **Disconnect the lab from every other network.** Check that its devices cannot reach the internet.
2. Use only equipment that can be wiped. Keep a keyboard and screen, or a serial console, connected.
3. Start with monitoring only, then practise the emergency stop **before** enabling enforcement.
4. Only run attacks inside the lab, with permission. When you finish, stop the service **first**, then run
   `sudo nft delete table inet cognisecure` so that no rules are left behind.

## Passive evaluation

Get written permission and a privacy review first, because it records addresses and activity. Use a
mirror (SPAN) port if possible. It must stay in shadow mode with `NGFW_EXECUTE=0`, `NGFW_ML_ENFORCE=0`,
HTTPS, two-step sign-in, scheduled backups and monitoring. Run `doctor` after each change. People must
review the alerts. For the 14-day check, see [validation](../validation/README.md#1-monitoring-for-14-days).

## Before any production use

**These are requirements, not steps that make it ready.** Every one is BLOCKED today:

- 14 days of passive monitoring, reviewed by people
- Tests of throughput, packet loss, failures and reboots on your exact gateway hardware
- An independent penetration test, with critical and high findings fixed and retested
- Recovery tested on another machine, and alerts tested with the people who will respond
- A licence, a private security contact, and legal and privacy approval
- A decision about **fail-open** behaviour. There is no failover
- If used, a real identity provider

Also plan rollback, emergency access that does not use this network, monitoring from elsewhere, and who
is on call. Keep AI blocking off until every
[AI requirement](EXPERIMENTAL_METHODOLOGY.md#requirements-before-the-ai-may-block-by-itself) is met.

## Rolling back

1. If blocking is causing harm, use the [emergency stop](NETWORK_DEPLOYMENT.md#emergency-stop) first.
2. Make a backup, and keep the current image, `.env` and data.
3. Stop the service. Start the old image with its old `.env` and **the backup made before the upgrade**.
   **Never open this version's data with 1.2 or 2.0.0-rc1** ([why](MAINTENANCE.md#upgrade)).
4. Check `doctor`, the rules and one real test block. Resume only when it is safe.

## Supported platforms

"Tested" means that the automated suites ran on it.

| Platform | Status |
|---|---|
| Image on Linux 6.12, arm64, in Docker Desktop on macOS | **Tested**: one server with SQLite |
| macOS for development, with Python 3.13 | Used for unit tests. Cannot enforce rules |
| Physical Linux gateway, or Linux outside Docker Desktop | **Not tested** |
| x86-64 | **Not tested.** The image has not been built or run on it |
| Redis | Outages were tested with one server. Multiple servers and backups: **not tested** |
| Kubernetes | Files are checked only. **Never installed, so not production-tested** |
| Chromium | Tested. Other browsers: **not tested** |
| Windows, Wi-Fi access point, XDP, GPU, high availability, several nodes | **Not supported** |

## What each image can do

| | Demo and `docker-compose.prod.yml` | `docker-compose.gateway.yml` |
|---|---|---|
| User | Not root | **Root**, with only NET_ADMIN and NET_RAW |
| Network | Private network. Only Caddy is reachable in the HTTPS setup. The demo listens on this computer | **The host's network** |
| Files | Read-only, except data and `/tmp` | The same |
| Limits | Memory, CPU, processes and log size | The same |
| Health | Docker checks that the process responds. **Use `/readyz` and alerts to check protection** | The same |
| Stopping | Up to 30 seconds to finish. The sensor stops before the API | The same. **Rules already in the kernel stay** |

Secrets are only in `.env`, which must be private (`chmod 600`) and backed up separately from the data. The
setup tool makes them. Never use the values in examples, and never commit `.env` to Git.
