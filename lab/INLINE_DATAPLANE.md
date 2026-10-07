# Inline data plane (NFQUEUE) — the production firewall data path

By default CogniSecure captures traffic with a batched `tcpdump` tap (a flow is scored a few
seconds after it appears). The **inline data plane** removes that lag: the Linux kernel hands
each not-yet-classified packet to CogniSecure for an *immediate* verdict, and every rule the
firewall installs is then enforced by the kernel **at line rate**. This is what makes it an
inline firewall rather than a detect-and-block-later sensor.

Enable it with `NGFW_DATAPLANE=nfqueue` (the `lab/docker-compose.inline.yml` deployment).

## How it works

Two nftables chains on the same hook, evaluated in priority order:

```
 forward/input  priority -10   chain "cognisecure"   -> enforced DROP / RATE_LIMIT rules
 forward/input  priority   0    chain "cs_inspect"    -> queue num 0 bypass  (to userspace)
```

- A source that is **already blocked** is dropped at priority -10 and never reaches userspace —
  kernel line rate.
- **Unclassified** packets hit priority 0 and are queued to the inline engine
  (`ngfw/dataplane/inline.py`), which:
  1. re-checks the rule table (backstop), then
  2. on the **first packet of a new flow** runs the deterministic `ProtectionEngine`; if it trips
     (scan/flood/brute-force) it installs a drop rule — so the rest of that source is dropped at
     -10, line rate — and drops this packet;
  3. otherwise ACCEPTs, while aggregating the flow. **Completed flows** are POSTed to the API for
     full ML scoring, which installs its own rules the kernel then enforces inline.
- `bypass` means **fail-open**: if the inline process dies, the kernel forwards normally instead
  of black-holing the network. The container exits if either half dies so the orchestrator
  restarts it.

Heavy ML never runs in the packet path (it needs whole-flow features). The deterministic layer is
the true per-packet enforcer; the ML layer enforces "inline" through the rules it installs.

## Run it (PC A, Linux)

Same A/B/C wiring as [GATEWAY_DEPLOY.md](GATEWAY_DEPLOY.md) (A has two NICs, B behind, C outside):

```bash
docker build -t cognisecure/ngfw:latest --build-arg TRAIN_AT_BUILD=0 .
docker compose -f lab/docker-compose.inline.yml up --build
```

## Verify on the box

```bash
# the inspect chain funnels unclassified packets to the queue
sudo nft list ruleset | grep -A2 cs_inspect        # -> queue num 0 bypass

# from PC C: attack PC B through A
nmap -sS -p- 192.168.20.50

# on PC A: the scanner is now dropped at line rate, installed by the inline engine
sudo nft list table inet cognisecure               # drop rule, comment source protection-inline
curl -s localhost:8000/api/v1/summary | python3 -m json.tool   # protection.by_detector, model_errors
```

From C the scan stops responding within a second or two of tripping; from B, legit traffic flows.

## Honest performance note

- **Enforcement of known-bad / tripped sources:** kernel line rate (priority -10 drop).
- **First packets of a new flow:** a userspace round-trip per packet — sub-millisecond, but
  NFQUEUE throughput is realistically hundreds of Mbps on commodity hardware, not multi-Gbps.
- **ML verdicts:** arrive at flow completion/idle, then enforced inline for the rest of the
  source's traffic.

For true multi-Gbps line-rate inline inspection you move the fast path into the kernel with
**eBPF/XDP** or into userspace poll-mode drivers with **DPDK** — the proposal's stated future
work. NFQUEUE is the correct, standard stepping stone and is production-real for edge/branch and
lab-to-mid-scale deployments.

## Which data plane

| | Batch tap (`tcpdump`) | Inline (`NFQUEUE`) |
|---|---|---|
| Deployment | `docker-compose.gateway.yml` / `host.yml` / `lab.yml` | `docker-compose.inline.yml` |
| Block latency | ~ one capture rotation (seconds) | per-packet verdict; line rate once a rule exists |
| In the packet path? | no (mirror/copy) | yes (verdict per packet) |
| Best for | demos, mirrored-SPAN monitoring | a real inline firewall |
