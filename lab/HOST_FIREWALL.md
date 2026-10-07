# CogniSecure as a host firewall — "another PC attacks mine, my firewall blocks it"

This is the simple, real-world setup: **CogniSecure runs on one machine and protects it.**
Another machine on the same network attacks it, and CogniSecure drops the attacker with real
`nftables` rules — exactly how a host firewall behaves.

```
   Machine B (attacker)                 Machine A  (runs CogniSecure firewall)
   any PC on the LAN  ── nmap/hydra ──►  192.168.1.20
                                         CogniSecure sees it on its own NIC,
                                         scores it, and drops B in the nft INPUT chain
```

Only one rule of physics to know: **`nftables` is Linux-only.** So the firewall machine (A)
must be Linux. The attacker (B) can be anything — Windows, Mac, another Linux box. On a Mac,
run A inside a Linux VM (UTM/Multipass/VirtualBox); that VM *is* "Machine A", and your Mac can
be "Machine B".

---

## Run it

**On Machine A** (the Linux box you want to protect — needs Docker):

```bash
docker build -t cognisecure/ngfw:latest --build-arg TRAIN_AT_BUILD=0 .
docker compose -f lab/docker-compose.host.yml up --build
```

That starts the firewall in **host mode**: it taps machine A's own traffic, scores every flow,
and enforces in the `input` chain. Dashboard: `http://<machine-A-ip>:8000`.

> `network_mode: host` makes the container share Machine A's real network stack, so the nft
> rules and the packet capture apply to the actual machine. This is why A must be Linux.

**On Machine B** (the attacker — any PC on the same network):

```bash
# port scan
nmap -sS -p- <machine-A-ip>
# SSH brute force (if A exposes SSH)
hydra -l someuser -P /usr/share/wordlists/rockyou.txt ssh://<machine-A-ip>
```

Within ~5–10 s the scan/brute-force trips CogniSecure and Machine B is dropped. Re-run the
scan from B and it now hangs / shows the host as down.

---

## Prove it blocked

On Machine A:

```bash
# the real kernel rule CogniSecure just wrote (note: input chain, drop on the attacker's IP)
sudo nft list table inet cognisecure

# same thing via the API, with reason + TTL
curl -s localhost:8000/api/v1/rules | python3 -m json.tool

# what it detected, and the tamper-evident audit record for the blocking flow
curl -s localhost:8000/api/v1/events | python3 -m json.tool
```

From Machine B, the attack tool timing out / the host going dark is the user-visible proof.
The rule auto-expires (TTL 3600 s) or you can clear it: `DELETE /api/v1/rules/<id>`.

---

## Two deployment shapes — pick the one your report needs

| | **Host firewall** (this file) | **Inline gateway / NGFW** ([LAB_GUIDE.md](LAB_GUIDE.md)) |
|---|---|---|
| Protects | the machine it runs on | other machines *behind* it |
| nft chain | `input` (`NGFW_FW_MODE=host`) | `forward` (`NGFW_FW_MODE=forward`) |
| Setup | 1 Linux box | attacker + gateway + victim |
| Feels like | a personal/endpoint firewall | a corporate network firewall |
| What drives the block | the ML engine | ML **and** micro-segmentation |

Both are the same codebase; only `NGFW_FW_MODE` and the topology differ.

---

## If the attack isn't getting blocked
Host mode relies on the **ML engine** (micro-segmentation is off here, because a real LAN's IPs
don't map to the policy's segments). Check, on Machine A:

- `docker compose -f lab/docker-compose.host.yml exec firewall cat /caps/ship.log`
  — are flows being extracted and POSTed? (scapy/tcpdump errors surface here.)
- `curl -s localhost:8000/api/v1/summary` — look at `model.threshold` and `model.test`
  detection rate. A `-p-` SYN scan (65k tiny flows) is the loudest, most reliable trigger.
- Make sure B is actually routing to A (same subnet, `ping <machine-A-ip>` works).

If you need a **guaranteed, deterministic** block for a live viva regardless of the model, use
the inline-gateway lab ([LAB_GUIDE.md](LAB_GUIDE.md)): there, micro-segmentation's default-deny
blocks the attack on policy alone, so it never depends on model confidence.

---

## Safety / scope
Point `nmap`/`hydra` only at **your own** Machine A on a network you control. These are standard
tools for testing your own firewall; don't aim them at anything you don't own.
