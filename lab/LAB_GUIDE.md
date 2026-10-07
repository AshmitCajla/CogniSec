# CogniSecure — Live Attack Lab

This lab stages the one thing the prototype couldn't demo in a sandbox: a **real attack
across hosts, detected and blocked in real time**. An attacker VM runs `nmap` and `hydra`
against a victim VM; CogniSecure sits on the wire between them, scores the traffic with the
bundled model, and drops the attacker with real `nftables` rules.

It answers your three questions:

1. **How do I do this?** → the topology + pipeline below.
2. **Can someone just download it and it works?** → yes: `./lab/up.sh` (Docker, cross-platform).
3. **How do I prove it + live-test with a real attack?** → the "Run the attack" and "Prove it"
   sections.

---

## 1. Why the topology looks like this

Your enforcer (`ngfw/firewall/enforcer.py`) hooks the **`forward`** chain and drops on
`ip saddr`:

```
add chain inet cognisecure forward { type filter hook forward priority -10 ; policy accept ; }
add rule  inet cognisecure forward ip saddr <attacker> ... drop
```

`hook forward` only sees traffic **routed *through*** the box — not traffic *to* it. So
CogniSecure must be the **gateway between attacker and victim**, not a passive tap. The lab
builds exactly that:

```
  attacker (Kali)                 sensor = CogniSecure gateway              victim
  10.10.2.10  ───────────────►  10.10.2.2 | forwards | 10.20.0.2  ───────►  10.20.0.10
  "dev" segment                   nftables forward chain (drops here)      "servers" segment
       route 10.20.0.0/24 via 10.10.2.2            route 10.10.2.0/24 via 10.20.0.2
```

Pipeline each flow takes (all already in your code):

```
tcpdump tap ─► ngfw.capture.pcap_flows (your tested extractor) ─► POST /api/v1/flows
           ─► ensemble + sequence models ─► micro-segmentation + UEBA + DRL policy
           ─► BLOCK ─► Enforcer ─► nft drop in the `forward` chain ─► attacker cut off
```

**The segment choice is deliberate.** In `config/policy.yaml`, `dev → servers` is allowed on
22/80/443, so *baseline SSH/HTTP works* — the demo isn't just "deny everything." The **attack
behaviour** is what trips the system two independent ways, which is a strong story for a viva:

- **ML engine** flags the port-scan fan-out and the SSH brute-force pattern.
- **Micro-segmentation** (default-deny) flags scan hits on ports outside the allowed set.

Both converge on `action = BLOCK` for `attacker → victim`, and every subsequent packet is
dropped at the sensor.

---

## 2. Download-and-run (the portable answer)

**Prereq:** Docker Desktop (Mac/Windows/Linux). Nothing else — the trained model, ONNX exports
and dashboard are already in the repo and get mounted in, so there's no training step.

```bash
./lab/up.sh
```

That builds the CogniSecure image (no build-time training), builds the attacker/victim boxes,
wires the two segments, and starts everything. Open **http://localhost:8000** for the live SOC
dashboard.

> **Why Docker and not VMs for the shareable version:** it's one command and identical on every
> machine, and `nftables` runs inside the sensor container with `NET_ADMIN`. The routing works
> because the sensor straddles both Docker networks — the exact "inline gateway" the `forward`
> hook needs. For a hardware-faithful multi-host demo, see §5.

---

## 3. Run the attack

In a second terminal:

```bash
docker compose -f lab/docker-compose.lab.yml exec attacker /opt/attack.sh
```

`attack.sh` does, in order:

0. **baseline** `curl http://10.20.0.10` → succeeds (allowed path).
1. **`nmap -sS -p-`** full TCP SYN scan of the victim.
2. **`hydra`** SSH brute-force against `labuser` with a small password list.
3. **re-test** `nmap` + `curl` → now **blocked** (host "down" / timeout).

Because the tap rotates every 5 s (`CAP_ROTATE`), the block lands within ~5–10 s of the scan
starting — usually *mid-scan*, which is the dramatic moment to screenshot.

---

## 4. Prove it works

Run these on the host while/after the attack:

| What you show | Command |
|---|---|
| **The block rule CogniSecure created** | `docker compose -f lab/docker-compose.lab.yml exec sensor nft list table inet cognisecure` |
| **Rules via the API** (reason, source, TTL) | `curl -s localhost:8000/api/v1/rules \| python3 -m json.tool` |
| **Live detections / verdicts** | `curl -s localhost:8000/api/v1/events \| python3 -m json.tool` |
| **Tamper-evident audit trail** (the exact flow that caused the block) | `curl -s localhost:8000/api/v1/summary` then `curl -s localhost:8000/api/v1/audit/<flow_id>` |
| **Dashboard** | open http://localhost:8000 — detections, network graph, SOAR runs, Zero-Trust panel |
| **Attacker's own view** | the final `nmap`/`curl` in `attack.sh` times out = dropped on the wire |

A clean before/after for the report:

```bash
# before attack — attacker can reach the victim
docker compose -f lab/docker-compose.lab.yml exec attacker curl -s -m3 -o /dev/null -w '%{http_code}\n' http://10.20.0.10/
# ...run attack.sh...
# after — same command times out, and the sensor shows a drop rule with ip saddr 10.10.2.10
```

You can show the rule auto-expires too: its TTL is 3600 s (`ttl_seconds` in the `Rule`), and
`DELETE /api/v1/rules/<id>` restores access immediately — proof enforcement is dynamic, not a
static firewall.

### If nothing gets blocked — checklist
- `docker compose -f lab/docker-compose.lab.yml exec sensor cat /caps/ship.log` — are flows being
  extracted and POSTed? (scapy/tcpdump errors show here.)
- `docker compose -f lab/docker-compose.lab.yml exec sensor sysctl net.ipv4.ip_forward` → must be `1`.
- `docker compose -f lab/docker-compose.lab.yml logs sensor` → API healthy? nft errors?
- Confirm `NGFW_EXECUTE=1` and `NGFW_BACKEND=nftables` in the sensor env (compose sets both).
- Make the attack louder: `nmap -sS -p-` fans out to 65k ports — that alone trips both the scan
  detector and segmentation.

---

## 5. Hardware-faithful alternative (3 real VMs) — for the written report

The container lab *is* a multi-host, routed, real-attack demo. If your rubric wants genuine
separate machines (or you want to say "VirtualBox/VMware/bare metal"), the mapping is 1:1:

- **attacker VM** — Kali. `ip route add 10.20.0.0/24 via <sensor-dev-ip>`.
- **sensor VM** — Ubuntu, two NICs (one per subnet), `sysctl -w net.ipv4.ip_forward=1`, run the
  repo with `NGFW_BACKEND=nftables NGFW_EXECUTE=1 NGFW_SEGMENTATION=enforce NGFW_MODE=autonomous`
  and the same `tcpdump → pcap_flows → /api/v1/flows` tap (`lab/provision/sensor-entrypoint.sh`
  works as-is). Needs root for `nft`.
- **victim VM** — anything with SSH + a web server; `ip route add <attacker-subnet> via <sensor-server-ip>`.

To make it reproducible/"download and `vagrant up`", put a multi-machine `Vagrantfile` at the
repo root that declares the three boxes, assigns the two private networks, and runs the three
`lab/provision/*-entrypoint.sh` scripts as provisioners. Same pipeline, same commands to prove
it — only the substrate changes.

### Swapping the tap for real Zeek
The lab uses `tcpdump → pcap_flows` because that extractor is already tested. To make it
literally "Zeek →", run Zeek on the sensor and either (a) point Zeek at a rotating pcap dir and
feed those files to `pcap_flows`, or (b) add a thin shipper that reads `conn.log` and POSTs the
same flow JSON to `/api/v1/flows`. The detection/enforcement half is unchanged.

---

## 6. Safety / scope
Everything here targets **your own lab hosts on isolated private networks** — the attacker,
victim and sensor you just launched. `nmap`/`hydra` are standard tools for testing your own
IDS/IPS. Don't point them at hosts or networks you don't own. The two segments are isolated
Docker networks; tear the whole thing down with:

```bash
docker compose -f lab/docker-compose.lab.yml down -v
```
