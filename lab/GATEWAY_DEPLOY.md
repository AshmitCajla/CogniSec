# CogniSecure as an inline gateway firewall (PC A protects PC B from PC C)

This is the "real firewall" deployment: **PC A** sits on the wire between the attacker and the
victim, **PC B** (victim) lives behind it, **PC C** attacks B, and A drops C. It uses the
`forward`-chain enforcement mode — the same way a Palo Alto / pfSense box works.

```
   PC C  (attacker)                 PC A  (CogniSecure gateway)                PC B  (victim)
   192.168.10.50  ── eth0 ───────►  192.168.10.1 | forwards | 192.168.20.1  ──── eth1 ──►  192.168.20.50
   gw 192.168.10.1                   inspects every forwarded flow, drops C      gw 192.168.20.1
```

`nftables` is Linux-only, so **PC A must be Linux** (bare metal or a Linux VM). B and C can be
any OS.

---

## 1. Wire it up

PC A needs **two network interfaces** — one toward C ("outside"), one toward B ("inside"). Any of:
- two built-in NICs, or one NIC + a USB-Ethernet adapter (cheapest);
- two small unmanaged switches (C-side and B-side), or one managed switch with two VLANs;
- direct cables (modern NICs auto-cross-over) — C↔A and B↔A straight into A's two ports.

If you only have VMs: give the VM that is PC A two virtual NICs on two isolated host-only
networks, put C on one and B on the other. (That is exactly what `lab/docker-compose.lab.yml`
automates on a single machine — use it if you don't have the hardware.)

---

## 2. Address the three machines

**PC A** (gateway) — set the two NIC IPs; forwarding is enabled by the container:
```bash
sudo ip addr add 192.168.10.1/24 dev eth0      # outside (attacker side)
sudo ip addr add 192.168.20.1/24 dev eth1      # inside (protected side)
sudo ip link set eth0 up && sudo ip link set eth1 up
```
**PC C** (attacker):
```bash
sudo ip addr add 192.168.10.50/24 dev eth0
sudo ip route add 192.168.20.0/24 via 192.168.10.1     # reach B through A
```
**PC B** (victim):
```bash
sudo ip addr add 192.168.20.50/24 dev eth0
sudo ip route add default via 192.168.20.1             # all traffic through A
```
Sanity check: from C, `ping 192.168.20.50` should work *before* you start the firewall.

---

## 3. Start the firewall on PC A

```bash
docker build -t cognisecure/ngfw:latest --build-arg TRAIN_AT_BUILD=0 .
docker compose -f lab/docker-compose.gateway.yml up --build
```
Dashboard/API: `http://192.168.10.1:8000` (or A's inside IP). It is now forwarding between the
two segments, tapping the forwarded traffic, and enforcing in the `forward` chain.

> **Give B internet too?** Add NAT on A: `sudo nft add table ip nat; sudo nft add chain ip nat
> post '{ type nat hook postrouting priority 100; }'; sudo nft add rule ip nat post oifname eth0
> masquerade`. Not needed for the C→B attack demo.

---

## 4. Attack from C, watch A protect B

From **PC C**:
```bash
nmap -sS -p- 192.168.20.50                 # scan the victim through the firewall
hydra -l someuser -P wordlist ssh://192.168.20.50
```
Within ~5–10 s CogniSecure on A detects it and drops C. Prove it **on PC A**:
```bash
sudo nft list table inet cognisecure        # a forward drop: ip saddr 192.168.10.50
curl -s localhost:8000/api/v1/rules | python3 -m json.tool
```
From **PC C**, re-run the scan — it now times out. From **PC B**, legitimate traffic still flows.
That is a real inline firewall blocking a real cross-host attack.

---

## 5. Bare-metal (no Docker) — the "installed product" shape

On a dedicated Linux gateway you can run it as a service instead of a container:
```ini
# /etc/systemd/system/cognisecure.service
[Unit]
Description=CogniSecure NGFW gateway
After=network-online.target
[Service]
Environment=NGFW_BACKEND=nftables NGFW_EXECUTE=1 NGFW_FW_MODE=forward NGFW_MODE=autonomous AUTH_DISABLED=0
ExecStartPre=/sbin/sysctl -w net.ipv4.ip_forward=1
ExecStart=/opt/cognisecure/.venv/bin/uvicorn ngfw.api.server:app --host 0.0.0.0 --port 8000
WorkingDirectory=/opt/cognisecure
Restart=always
[Install]
WantedBy=multi-user.target
```
Run the capture tap (`lab/provision/ship.sh` logic) as a second unit, and turn **auth on**
(`AUTH_DISABLED=0`, set `JWT_SECRET`). That is the realistic "deploy it on a box" form.

---

## 6. "Production scale" — honest roadmap

What you have is a **deployable prototype that behaves like a real firewall**. Turning it into a
production *product* is a real engineering program; here's the gap, biggest-impact first, so you
can present it as roadmap (and pick one or two to actually deepen):

1. **Inline data plane (the #1 gap).** Today capture is userspace `tcpdump` batched every ~5 s,
   so enforcement lags a few seconds — fine for a demo, not line-rate. Production needs a
   per-flow inline path: nftables **NFQUEUE** (verdict in userspace, the realistic next step),
   or **eBPF/XDP** / **DPDK** for Gbps line rate (your proposal's stated future work). This is
   what separates "detect-and-block" from "inline firewall."
2. **Packaging & ops.** Versioned container/`.deb`, a real config file, TLS on the API, **auth on
   by default**, structured log shipping to the SIEM connectors you already have.
3. **HA & scale-out.** Multiple gateways sharing the Redis state store (already supported) behind
   health checks, with failover so a gateway crash doesn't drop the network.
4. **Hardening of the firewall itself.** Least-privilege (drop to a capability set, seccomp),
   signed releases, fail-closed vs fail-open policy per deployment.
5. **Validation at scale.** Throughput/soak tests (`make loadtest` is a start), real-traffic and
   real-dataset evaluation, and a third-party-style pen test.
6. **Management plane.** Central policy distribution, cert lifecycle, model/rule updates (MLSecOps
   pipeline), operator RBAC.

For the capstone, #1 (even just an NFQUEUE inline mode) plus #2 would be the most impressive,
genuinely-beyond-prototype additions. The rest is product-company territory — present it as the
path, not as done.

---

## Which deployment to use

| Goal | Use |
|---|---|
| Protect a host, attack from another | `lab/HOST_FIREWALL.md` (`docker-compose.host.yml`) |
| **PC A protects PC B from PC C (this)** | `lab/docker-compose.gateway.yml` (real NICs) |
| Same topology on one machine, no extra hardware | `lab/docker-compose.lab.yml` (`lab/up.sh`) |
