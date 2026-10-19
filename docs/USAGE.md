# CogniSecure — Complete Usage Guide

Every way to deploy and drive CogniSecure: the one-machine demo, the 3-system inline gateway,
the 2-system host firewall, and whether/how it can run over Wi-Fi. Plus the attack dashboard and
an environment-variable reference.

> **One rule that governs all of this:** a firewall can only drop traffic that **passes through
> the machine it runs on**. nftables enforcement is Linux-only. Everything below follows from
> those two facts.

---

## 0. Prerequisites
- **Firewall host:** Linux (bare metal or VM) with `nftables`, `tcpdump`, Docker. (macOS/Windows
  can run the firewall only inside a Linux VM.)
- Attacker / victim machines: any OS.
- Build once: `docker build -t cognisecure/ngfw:latest --build-arg TRAIN_AT_BUILD=0 .`

---

## 1. One-machine demo (no extra hardware) — start here
Runs attacker + gateway + victim as three containers and drives a full attack, metrics and report.
```bash
make demo              # python -m scripts.demo ; add ARGS="--keep-up" to leave it running
```
Then open the **attack dashboard**: http://localhost:8000/attack
Artifacts: `artifacts/demo/REPORT.md`, `metrics.json`, `timeseries.jsonl`.
This is the most reliable demo and proves the full A→gateway→B inline path.

---

## 2. Three systems — deployed gateway, connected victim, attacker (the "real firewall")
PC A is the firewall **between** the attacker and the victim; B lives behind A; C attacks B
through A; A drops C.

```
 PC C (attacker) ──► PC A (CogniSecure gateway: forward + inspect + drop) ──► PC B (victim)
```

**PC A** needs two interfaces (two NICs, or one NIC + a USB-Ethernet adapter). Wire C to one side,
B to the other (direct cables or two small switches).
```bash
# PC A — one interface per side, forwarding enabled by the container
sudo ip addr add 192.168.10.1/24 dev eth0      # attacker side
sudo ip addr add 192.168.20.1/24 dev eth1      # victim side
sudo ip link set eth0 up && sudo ip link set eth1 up
docker compose -f lab/docker-compose.gateway.yml up --build     # host-net, forward mode
```
```bash
# PC C (attacker):  sudo ip addr add 192.168.10.50/24 dev eth0 ; sudo ip route add 192.168.20.0/24 via 192.168.10.1
# PC B (victim):    sudo ip addr add 192.168.20.50/24 dev eth0 ; sudo ip route add default via 192.168.20.1
```
Attack from C: `nmap -sS -p- 192.168.20.50` (and `hydra -l user -P list ssh://192.168.20.50`).
Verify on A: `sudo nft list table inet cognisecure` shows `ip saddr 192.168.10.50 … drop`; dashboard
at `http://192.168.20.1:8000/attack`. Details and switch/VLAN options: `lab/GATEWAY_DEPLOY.md`.
For **per-packet inline** enforcement instead of the batch tap, use `docker-compose.inline.yml`
(NFQUEUE) — see `lab/INLINE_DATAPLANE.md`.

---

## 3. Two systems — deployed on the victim, attacked (host firewall)
CogniSecure runs **on the machine it protects**; another machine attacks it over the same network.
Works on a flat LAN or Wi-Fi with no special wiring (it inspects traffic destined *to* this host).

```bash
# On the PROTECTED Linux machine:
docker compose -f lab/docker-compose.host.yml up --build
# From any attacker on the same network:
nmap -sS -p- <protected-ip>
```
Verify on the protected machine: `sudo nft list table inet cognisecure` (drops `ip saddr <attacker>`),
dashboard at `http://localhost:8000/attack`. Details: `lab/HOST_FIREWALL.md`.

---

## 4. Can it be deployed and connected **wirelessly**? Yes — three ways

The catch: on a shared Wi-Fi, clients talk to each other **through the access point**, so a
firewall sitting as "just another client" is *not* in the path and cannot protect other clients.
To protect machines wirelessly, the firewall must be **on the path**. Options, best first:

**(a) Firewall *is* the Wi-Fi access point (true wireless inline).** The firewall PC runs a Wi-Fi
hotspot (hostapd); clients connect to *that* hotspot; the firewall uplinks via Ethernet (or a 2nd
Wi-Fi adapter). Every client packet routes through the firewall → it inspects and drops inline.
This is fully scripted — see **`lab/WIFI_AP_DEPLOY.md`** for the runbook and troubleshooting:
```bash
# PC A (Linux, Wi-Fi card with AP mode + an uplink e.g. eth0):
sudo apt install -y hostapd dnsmasq iw nftables
sudo WLAN_IFACE=wlan0 UPLINK_IFACE=eth0 SSID=CogniNet PASSPHRASE='ChangeMe12345' \
     ./lab/wifi-ap/setup-ap.sh                      # wlan0 -> AP @ 10.9.0.1, DHCP + NAT
CAP_IFACE=wlan0 docker compose -f lab/docker-compose.gateway.yml up --build   # inline firewall
# teardown: sudo ./lab/wifi-ap/teardown-ap.sh
```
Clients join the `CogniNet` Wi-Fi and get a `10.9.0.x` lease; an attacker on the uplink side hits a
client's IP — traffic crosses PC A and is inspected/blocked. A genuine **wireless deployment**:
clients connect over the air, the firewall is inline. (Same-subnet client-to-client has an L2
caveat; `lab/WIFI_AP_DEPLOY.md` explains the two correct topologies.)

**(b) Firewall behind the Wi-Fi AP (the production pattern).** Put the AP in bridge mode and the
firewall between the AP and the upstream/internet (AP → firewall → router). All Wi-Fi clients route
through the firewall. Same `docker-compose.gateway.yml`, just wired upstream of the AP. This is how
a real office Wi-Fi is protected.

**(c) Host firewall over Wi-Fi (no extra hardware).** Section 3 works directly over Wi-Fi: both the
protected machine and the attacker are on the same Wi-Fi, and the firewall protects *itself*. This
is the easiest wireless demo and needs nothing but the two machines.

> Not recommended for anything but a lab: forcing yourself inline on a flat Wi-Fi via ARP spoofing.
> Real firewalls are deployed inline (a, b), not by poisoning the segment.

---

## 5. The attack dashboard (for demos / video)
A standalone, demo-focused view separate from the full SOC dashboard:
- **URL:** `http://<firewall>:8000/attack` (served same-origin by the API).
- Shows: a live SECURE → UNDER ATTACK → THREAT BLOCKED banner, the attacker→firewall→victim
  topology with the link severing on block, headline metrics (time-to-block, flows, latency), a
  live threat feed with the **AI explanation (XAI) and top contributing factors per attack**, and
  the enforced rules + deterministic-detector tallies.
- Open it as a file too: `dashboard/attack-demo.html?api=http://<firewall>:8000`.

The full SOC dashboard (network graph, SOAR, Zero-Trust, UEBA) remains at `/`.

---

## 6. Brutal test (stress + robustness)
Against any running deployment:
```bash
python -m scripts.brutal_test --api http://localhost:8000
```
Checks malformed-input resilience, throughput, detection coverage across all attack classes,
benign false-positive rate, memory bound under a spoofed-source flood, deterministic blocking, and
evasion resilience. Writes `artifacts/brutal_test.json`.

---

## 7. Key environment variables
| Var | Meaning |
|---|---|
| `NGFW_BACKEND` | `dryrun` (log only) or `nftables` (enforce) |
| `NGFW_EXECUTE` | `1` to actually apply nft rules to the kernel (needs root + NET_ADMIN) |
| `NGFW_FW_MODE` | `forward` (gateway) or `host` (protect this box) |
| `NGFW_DATAPLANE` | batch tap (default) or `nfqueue` (per-packet inline) |
| `NGFW_SEGMENTATION` | `monitor` or `enforce` (micro-segmentation default-deny) |
| `NGFW_MODE` | `shadow` / `assisted` / `autonomous` (automation level) |
| `CAP_IFACE` / `CAP_ROTATE` / `CAP_FILTER` | capture interface / slice seconds / BPF scope |
| `NGFW_ENV` | `dev` (default) or `prod`. In `prod` the API **refuses to boot** with auth off, a placeholder `JWT_SECRET`, or a weak `BOOTSTRAP_ADMIN` |
| `AUTH_DISABLED`, `JWT_SECRET`, `BOOTSTRAP_ADMIN` | API auth. Auth is **on by default**; `AUTH_DISABLED=1` only bypasses in dev/demo, never in `prod` |
| `NGFW_MAX_INFLIGHT` | concurrent heavy-inference requests before load-shedding (503); default 64 |
| `NGFW_STATE` | `memory` or `redis` (shared state for scale-out/HA) |

---

## 8. Production deployment (auth + TLS)
The production stack enforces auth and can terminate TLS:
```bash
# strong secrets are required — compose fails fast without them
export JWT_SECRET=$(openssl rand -hex 32)
export BOOTSTRAP_ADMIN=admin:$(openssl rand -hex 12)
export SITE_ADDRESS=ngfw.example.com          # a real domain gets an auto Let's Encrypt cert
docker compose -f docker-compose.prod.yml --profile tls up --build --scale worker=3
```
API is reachable via HTTPS through Caddy on :443. Without a domain, `SITE_ADDRESS=localhost` uses
Caddy's internal CA (self-signed). For a non-Docker box, `scripts/gen_certs.sh` + uvicorn
`--ssl-keyfile/--ssl-certfile`. Prometheus alert rules ship in `deploy/prometheus-alerts.yml`.

## 9. Publishable dataset (research artifact)
Freeze a versioned, reproducible release of the synthetic traffic and benchmark against it:
```bash
make dataset                                  # -> dataset/cognisecure-synth-v1.0/ (parquet+csv+npz+manifest+SHA256SUMS)
make dataset-bench DS=dataset/cognisecure-synth-v1.0            # score the trained ensemble
make dataset-bench DS=dataset/cognisecure-synth-v1.0 BASELINE=1 # RandomForest reference
```
Documentation (datasheet, schema, limitations, citation): `docs/DATASET_DATASHEET.md`.

## 10. Line-rate data plane (XDP, advanced)
The kernel XDP fast-path scaffold drops blocklisted sources at the NIC with no per-packet userspace
cost. Linux + `bcc` + root; see `lab/XDP_DATAPLANE.md`.
