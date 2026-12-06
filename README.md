# CogniSecure

A network security platform with a verified nftables firewall, scan and flood detection, AI traffic
classification, Zero Trust access decisions, guided incident response and a tamper-evident audit log,
all managed from one web console.

> The documentation (guides, reports, runbooks and demo evidence) is kept in a local `docs/` folder that is
> not part of this repository; it is provided with the capstone submission. Guide names below refer to it.

## Read this first

> **2.0.0-rc2 is validated in an isolated lab only. It is not for staging or production.** It is not a certified firewall, has had no
> independent penetration test, and has not been tested on physical gateway hardware or production
> traffic. **If you use inline enforcement in 1.2.0, upgrade, because it could block normal users.**
>
> **The AI can miss attacks.** In the latest lab test, with the attacker on a normal user's address, it detected
> 98.2% of attack flows from known tools and only **49.1% from seven completely new ones** (averaged over
> tools; 62.6% for six others in an earlier test). **It missed every flow from three of the seven,** and, in the
> earlier test, every flow from Slowloris and the OpenSSH-client attack. It recognises only denial of service, port scans,
> brute force and DNS tunnels.
>
> **False alarms may be much higher on other networks.** It flagged 0.008% of flows in one real capture of
> normal web browsing, but a similar capture was used in training. Earlier complex models trained
> without one flagged 58–76% of the same traffic.
>
> So **AI verdicts cannot block anything on their own by default**: a person must approve them. Rules
> for scans, floods and brute force, threat intelligence, and administrators' rules can act without approval
> once enforcement is on and shadow mode is off. Slow scans, unusual service logins, DNS tunnels, Slowloris,
> and FIN, NULL and Xmas scans only raise alerts by default. **The rules miss some Slowloris attacks, Slow POST, floods
> inside one flow, and scans spread over many sources.**

The delivery report (`docs/FINAL_V2_DELIVERY_REPORT.md`) explains what was verified. The acceptance
report (`docs/PRODUCTION_ACCEPTANCE_REPORT.md`) lists what is still needed for production.

## Set up from a fresh clone

[SETUP.md](SETUP.md) covers prerequisites, install, configuration, running and verification. [RUNBOOK.md](RUNBOOK.md) covers failures and recovery.

## Try the demo

You need Docker with about 4 GB of memory. The demo uses synthetic traffic, never changes your
network, and can only be opened from your own computer.

```bash
docker compose build
docker compose run --rm cognisecure python -m ngfw.cli create-user admin
docker compose up -d
```

Open http://localhost:8000 and sign in as `admin`. To remove the demo and its data, run
`docker compose down -v`.

## Use it on a network

| Goal | Guide |
|---|---|
| Choose and install a deployment | `docs/INSTALLATION.md` |
| Monitor over HTTPS with Docker | `docs/DOCKER_DEPLOYMENT.md` |
| Watch an interface, or protect a machine or network (Linux) | `docs/NETWORK_DEPLOYMENT.md` |
| Monitor on Kubernetes (never enforces) | `docs/KUBERNETES_DEPLOYMENT.md` |

**Locked out?** Run `python -m ngfw.cli emergency-stop --env .env`. If that fails, stop CogniSecure and
run `sudo nft delete table inet cognisecure`. More in `docs/TROUBLESHOOTING.md`.

All guides are listed in `docs/README.md`.

## How it decides

```
trusted device? → existing rule? → rules based on how connections turned out → AI model
                → guardrails and approval → nftables → read back from the kernel → audit log
```

A rule is shown as `enforced` only after it has been read back from the kernel. `simulated`, `failed`,
`suppressed`, `alert only`, `emergency stop` and `awaiting approval` are never shown as real blocks.

## Test it

```bash
make image            # build first
make test             # product tests (about 5 minutes)
make security-test    # also kernel, gateway and failure tests, plus scanners
make release-check    # everything, including browser, deployment and live alert tests (about 45 minutes)
make help             # all commands
```

## Repository layout

```
ngfw/        application: api, firewall, dataplane, capture, models, zerotrust, soar, security, cli
dashboard/   web console (React)
config/      Zero Trust policy
artifacts/   flow_model (real traffic), model (demo only), and experiments (all results)
deploy/      Caddy, Helm chart, Prometheus and Grafana; experimental/ is not for production
scripts/     tests, measurements, release tool and research experiments
validation/  tools and templates for checks that need real time, hardware or people (all BLOCKED)
tests/       by area, including enforcement/ (real kernel), e2e/ (live gateway) and frontend/ (browser)
lab/         traffic/ records training traffic safely. The attack lab, Wi-Fi and XDP parts are untested
docs/        (local only, not in git) guides, reports, demo runbooks and evidence
```

## Licence and credits

**No licence has been chosen, so by default nobody else has permission to use, copy or distribute this
code.** The team must choose one before sharing it. Third-party components are listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Capstone project CPG 188, Thapar Institute of Engineering & Technology. Team: Ashmit Cajla, Aakash
Chandra, Aastha Garg, Ananya and Ragini. Mentor: Dr. Sachin Kansal.
