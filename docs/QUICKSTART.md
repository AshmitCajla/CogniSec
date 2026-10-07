# CogniSecure — Quickstart (ready prototype)

Three ways to run it, from fastest to most production-like. A trained model, ONNX exports and
the built dashboard are already bundled, so nothing needs training to start.

## A. Single-node demo (30 seconds)

```bash
python3 -m venv .venv && source .venv/bin/activate
make install          # CPU PyTorch + requirements  (~3 min first time)
make verify           # 9/9 subsystem readiness check — confirms it works
make run              # http://localhost:8000   (API docs at /docs)
```

Open http://localhost:8000. The built-in simulator generates live traffic and launches an
attack campaign every 20 s; use **Launch attack** to trigger one yourself. The dashboard shows
live detections, the network graph, SOAR playbook runs, the approval queue, UEBA risk and the
Zero Trust panel.

Auth is off by default for the local demo (`AUTH_DISABLED=1` is the `make run` default). To try
auth: set `BOOTSTRAP_ADMIN=admin:yourpass JWT_SECRET=$(openssl rand -hex 32)` and remove
`AUTH_DISABLED`, then `POST /api/v1/auth/token`.

## B. Feed it real traffic

```bash
# from a packet capture (installs scapy)
pip install scapy
python -m ngfw.capture.pcap_flows capture.pcap --post http://localhost:8000/api/v1/flows

# or POST flows from any exporter (Zeek / CICFlowMeter / NetFlow)
curl -X POST localhost:8000/api/v1/flows -H 'Content-Type: application/json' -d '[{
  "src_ip":"10.10.1.12","dst_ip":"45.9.1.2","dst_port":443,"user":"aarav.00",
  "features":{"fwd_pkts":14,"bwd_pkts":12,"fwd_bytes":3100,"bwd_bytes":2400,"is_encrypted":1,
              "tls13":1,"ja3_rarity":0.95,"cert_self_signed":1,"beacon_score":0.92}}]'
```

## C. Scaled, secured stack (Redis + workers + monitoring + Zero Trust PEP)

```bash
export JWT_SECRET=$(openssl rand -hex 32) BOOTSTRAP_ADMIN=admin:$(openssl rand -hex 8)
docker compose -f docker-compose.prod.yml up --build --scale worker=3
```

* http://localhost:8000 — API + dashboard (`/metrics` for Prometheus)
* http://localhost:3000 — Grafana · http://localhost:9090 — Prometheus
* http://localhost:8080 — Envoy-protected app (per-request Zero Trust via ext_authz)

On Kubernetes: `helm install cognisecure deploy/helm/cognisecure` (workers autoscale 2→10).

Enable **real enforcement**: set `NGFW_BACKEND=nftables` **and `NGFW_EXECUTE=1`** (the latter
actually applies the rendered `nft` rules to the kernel — without it they are only logged;
container needs `NET_ADMIN` + root) and `NGFW_SEGMENTATION=enforce`. Choose where it enforces
with `NGFW_FW_MODE`: `forward` (default — inline gateway protecting hosts behind it) or `host`
(the `input` chain — protect the machine it runs on).

Choose the **data plane** with `NGFW_DATAPLANE`: the default batched `tcpdump` tap, or `nfqueue`
for a true **inline per-packet** path (the kernel asks CogniSecure for a verdict on each
unclassified packet; enforced rules drop at line rate). See `lab/` for ready-to-run live-attack
demos: `lab/LAB_GUIDE.md` (gateway, containers), `lab/HOST_FIREWALL.md` (protect one host),
`lab/GATEWAY_DEPLOY.md` (real 3-PC A→B→C hardware), `lab/INLINE_DATAPLANE.md` (inline NFQUEUE).

Set the **automation mode** with `NGFW_MODE` or `POST /api/v1/safety/mode`:
`shadow` (decide + log, never enforce) · `assisted` (auto-execute safe actions, queue
destructive ones for approval) · `autonomous` (auto within guardrails).

## Prove each claim

| Claim | Command | Expected |
|---|---|---|
| Everything works | `make verify` | 9/9 READY |
| Unit + integration tests | `make test` | 27 passed |
| Real-dataset accuracy | `make benchmark` (needs `data/`) | see `docs/RESULTS.md` |
| Throughput | `make loadtest` | ~2.5–3.6k flows/s per worker |
| Federated learning over mTLS | `make fl-net` | 3 orgs, secure aggregation |
| Distributed workers + shared state | `make prod` then `--scale worker=N` | rules shared across workers |

## Repo layout

```
ngfw/            core: data, models, xai, zerotrust, soar, rl, federated, firewall,
                 capture, api, state, serving, security, mlops, integrations, compliance
scripts/         train, train_rl, benchmark, loadtest, federated_*, zero_day, adversarial, smoke_test
dashboard/       React + D3 SOC dashboard (built into dashboard/dist)
deploy/          helm chart, envoy, prometheus, grafana, k8s manifests
docs/            ARCHITECTURE, RESULTS, PRODUCTION, QUICKSTART
artifacts/model/ the bundled trained model + ONNX exports + serving meta
tests/           27 unit + integration tests
```
