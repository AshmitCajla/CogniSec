# CogniSecure

A network security platform with a verified nftables firewall, scan and flood detection, AI traffic
classification, Zero Trust access decisions, guided incident response and a tamper-evident audit log,
all managed from one web console.

![CogniSecure console](docs/console-overview.jpg)

## Read this first

> **The bundled AI model is not ready for real networks.** It was trained only on synthetic traffic,
> where it detects 99.5% of attacks. In our live lab it **misclassified 50 of 50 normal connections as
> attacks**. They were short, very fast lab connections, so this is not an error rate for your network,
> but it shows that the synthetic score does not carry over to real traffic.
>
> For that reason, **AI verdicts cannot block anything on their own by default**. They are
> recommendations that a person must approve. Scan, flood and brute-force rules, threat intelligence
> and administrator rules still work without approval. Those rules are rate-based, so **slow attacks
> can evade them**: scanning one port a second is not detected.

CogniSecure is suitable for evaluation and for monitoring in a controlled environment. It is **not** a
certified firewall, and has not been tested on physical gateway hardware or production traffic. See
the [acceptance report](docs/PRODUCTION_ACCEPTANCE_REPORT.md) for exactly what was verified.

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
| Choose and install a deployment | [Installation](docs/INSTALLATION.md) |
| Monitor over HTTPS with Docker | [Docker](docs/DOCKER_DEPLOYMENT.md) |
| Watch an interface, or protect a machine or network (Linux) | [Network deployment](docs/NETWORK_DEPLOYMENT.md) |
| Monitor on Kubernetes (never enforces) | [Kubernetes](docs/KUBERNETES_DEPLOYMENT.md) |

**Locked out?** Run `python -m ngfw.cli emergency-stop --env .env`. If that fails, stop CogniSecure and
run `sudo nft delete table inet cognisecure`. More in [Troubleshooting](docs/TROUBLESHOOTING.md).

All guides are listed in [docs/README.md](docs/README.md).

## How it decides

```
trusted device? → existing rule? → scan, flood and brute-force rules → AI model
                → guardrails and approval → nftables → read back from the kernel → audit log
```

A rule is shown as `enforced` only after it has been read back from the kernel. `simulated`, `failed`,
`suppressed` and `awaiting approval` are never counted or shown as a real block.

## Test it

```bash
make image && make security-test    # everything, with a PASS / FAIL / BLOCKED summary
make test                           # product tests on this computer only
make help                           # all commands
```

## Repository layout

```
ngfw/        application: api, firewall, dataplane, capture, models, zerotrust, soar, security, cli
dashboard/   web console (React)
config/      Zero Trust policy
artifacts/   bundled model with its integrity manifest, and research results
deploy/      Caddy, Helm chart, Prometheus and Grafana; experimental/ is not for production
scripts/     tests, measurements, release tool and research experiments
tests/       product, security/, enforcement/ (real kernel), e2e/ (live gateway)
lab/         isolated attack lab, Wi-Fi access point and XDP experiments (both untested)
docs/        guides and reports; research/ holds the original academic documents
```

## Licence and credits

**No licence has been chosen, so by default nobody else has permission to use, copy or distribute this
code.** The team must choose one before sharing it. Third-party components are listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Capstone project CPG 188, Thapar Institute of Engineering & Technology. Team: Ashmit Cajla, Aakash
Chandra, Aastha Garg, Ananya and Ragini. Mentor: Dr. Sachin Kansal.
