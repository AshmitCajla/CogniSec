# Cloud gateway deployment

A free Oracle Cloud VM becomes a WireGuard gateway with CogniSecure inline. Your Mac and phone
connect with a full IPv4 tunnel, and a private test target sits behind the gateway.

```
Mac 10.66.0.2 ─┐                         Oracle Cloud VM (Ubuntu 24.04, arm64)
               ├─ WireGuard (udp 51820, also 443/53) ─ wg0 10.66.0.1
phone 10.66.0.3┘                              │  forward hook:
                                              │    prio -10  inet cognisecure  forward    (approved blocks: drop)
                                              │    prio   0  inet cognisecure  cs_inspect (NFQUEUE -> CogniSecure)
                                              │    prio  10  inet cs_gateway   forward    (VPN -> internet / lab only)
                                              ├─ WAN (found from the default route) ── NAT ── internet
                                              └─ cs-lab0 10.88.0.1 ── namespace cslab: target 10.88.0.2:8080
   console: https://10.66.0.1:8443 (VPN only)    API: 127.0.0.1:8000 (VM only)
```

## Files

| File | Runs on | Purpose |
|---|---|---|
| `scripts/cloud-deploy.sh` | Mac | Copies the files, runs the installer over SSH, fetches the Mac's WireGuard file |
| `deploy/cloud/gateway-install.sh` | VM | Idempotent install: packages, forwarding, WireGuard, lab, firewall, CogniSecure |
| `deploy/cloud/gateway-firewall.sh` | VM | NAT and forwarding policy: table `inet cs_gateway`, iptables `ACCEPT` rules marked `cs-gateway` |
| `deploy/cloud/lab-netns.sh`, `target.py` | VM | The private target |
| `deploy/cloud/docker-compose.cloud.yml`, `Caddyfile` | VM | CogniSecure (host networking) and the console on the VPN address |
| `deploy/cloud/*.service` | VM | systemd: lab namespace, target, firewall policy |
| `deploy/cloud/uninstall.sh` | VM | Rollback |
| `scripts/cloud-gateway-verify.sh` | VM | Checks real state; JSON with `--json` |
| `scripts/cloud-demo.sh` (`cloud_demo.py`), `deploy/cloud/trafficgen.py` | Mac | The demonstration over the VPN |
| `scripts/cloud-gateway-selftest.sh` | Mac (Docker) | Tests the whole design on a real kernel with real WireGuard before any VM exists |

## Configuration CogniSecure gets

From `ngfw.cli setup --mode gateway --dataplane nfqueue --automation supervised --mgmt 10.66.0.1/32`:

| Setting | Value | Why |
|---|---|---|
| `NGFW_ENV` | `prod` | Production checks; secure cookies |
| `NGFW_BACKEND`, `NGFW_EXECUTE` | `nftables`, `1` | Real kernel rules |
| `NGFW_FW_MODE` | `forward` | Rules only on the forward hook, never on input, so SSH, WireGuard and the console stay reachable |
| `NGFW_DATAPLANE` | `nfqueue` | Inline inspection of forwarded packets |
| `NGFW_MODE` | `supervised` | Every block or rate limit waits for an analyst |
| `NGFW_ML_ENFORCE` | `0` | The AI only recommends |
| `NGFW_REQUIRE_MFA` | `admin` | Administrators must use an authenticator app |
| `NGFW_MGMT_CIDRS` | `10.66.0.1/32` | The gateway's own VPN address is never blocked |
| Secrets (`JWT_SECRET`, `NGFW_AUDIT_KEY`, `NGFW_MFA_KEY`, ...) | random | Generated on the VM, in `/var/lib/cognisecure/cs.env` (root only) |

## Steps

1. **You:** create the VM (Oracle, or Azure for Students without a card) and open UDP 51820, 443 and
   53 ([runbook](CLOUD_GATEWAY_RUNBOOK.md), step 1).
2. **Deploy from the Mac:**
   ```bash
   scripts/cloud-deploy.sh ubuntu@<public-ip> -i ~/.ssh/cognisecure_oci
   ```
   It refuses to deploy a commit without the `supervised` mode. On first install it asks for the
   console administrator's password. For a VM with less than about 3 GB of memory, build the image on
   the Mac and copy it (`docker buildx build --platform linux/amd64 --load -t <tag> <git archive of the
   commit>`, then `--prebuilt <tag>`); the installer adds a 2 GB swap file on small VMs.
3. **Verify on the VM:**
   ```bash
   ssh -i ~/.ssh/cognisecure_oci ubuntu@<public-ip> sudo bash /opt/cognisecure-cloud/cloud-gateway-verify.sh
   ```
4. **You:** import the Mac's WireGuard file and connect ([runbook](CLOUD_GATEWAY_RUNBOOK.md), step 3).
5. **Demonstrate** from the Mac ([runbook](CLOUD_GATEWAY_RUNBOOK.md), step 5).

## Fail-open, fail-closed

| Failure | Result |
|---|---|
| CogniSecure stops or crashes | Fail-open: `queue ... bypass` forwards uninspected. Approved block rules stay in the kernel |
| Too many packets (over 8,000/s) | The excess passes uninspected and is counted. Blocks still apply |
| The VM reboots | WireGuard, lab, policy and CogniSecure start again (systemd and Compose restart policies). Blocks are restored from CogniSecure's saved state. **Not yet tested on a real VM** |
| `cs_gateway` missing | Forwarding then depends on the image's iptables; the verify script reports FAIL |
| WireGuard down | Clients lose the tunnel. The VM and SSH are unaffected |

## Limitations

* IPv4 only. IPv6 is not tunnelled: a Mac with IPv6 internet still sends IPv6 directly, outside the
  gateway. No IPv6 protection is claimed.
* The console lists devices and sensors seen in traffic. It does not show WireGuard peers. The
  verify script does that (`wg show`).
* Ampere A1 is arm64. The image has been built and tested on arm64, but never on Oracle.
* One VM, so no failover.
* Tested on Azure (x86_64, 1 GB). Not yet on Oracle Ampere (arm64).
