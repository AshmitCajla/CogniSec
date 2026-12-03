# Gateway VM setup report

## Choice

The team-demo brief prefers a local Linux VM "unless an already authenticated free cloud environment
is immediately available". One was: the Azure for Students VM built on 2 December, reachable over SSH
with an existing key, already running CogniSecure inline and already demonstrated end to end with the
physical Mac and phone. It was used, and **no local VM was created**. Multipass and UTM are not installed.

| | |
|---|---|
| Provider | Azure for Students (free credit; no card), region East Asia |
| Size | `Standard_B2ats_v2`: 2 vCPU, 1 GB memory (+2 GB swap), 64 GB disk |
| OS and kernel | Ubuntu 24.04.5 LTS, `7.0.0-1020-azure`, **x86_64** |
| CogniSecure | 2.0.0-rc2, image built from commit `ae7d48a` (branch `demo/tonight-live-prototype`), built on the Mac for amd64 and loaded on the VM |
| Mode | gateway, NFQUEUE inline, `supervised` (every block waits for an analyst), `NGFW_ML_ENFORCE=0`, MFA for admins, forward-mode rules |
| Network | `wg0` 10.66.0.1/24 (UDP 51820, also 443 and 53), WAN `eth0` with NAT, lab namespace `cslab` 10.88.0.2:8080 behind `cs-lab0` |
| Firewall | CogniSecure's own table `inet cognisecure` (forward priority -10, NFQUEUE at 0); the deployment's `inet cs_gateway` (forward policy drop, NAT, console only on `wg0`) |
| Deploy command | `scripts/cloud-deploy.sh azureuser@<ip> -i ~/.ssh/cognisecure_oci --ref ae7d48a --prebuilt cognisecure/ngfw:cloud-amd64-ae7d48a` |
| Verify command | `ssh ... sudo bash /opt/cognisecure-cloud/cloud-gateway-verify.sh` → `RESULT: PASS` (`TEAM_DEMO_EVIDENCE/gateway-verify-and-system.txt`) |

**Architecture caveat.** The gateway is x86_64. Most of rc2's historical evidence is arm64. These
results validate this x86_64 VM only; they say nothing new about arm64, and the earlier arm64 results
say nothing about this VM.

## Changes made today

1. **Tunnel MTU 1280 and TCP MSS clamping** (`deploy/cloud/gateway-firewall.sh`, `gateway-install.sh`,
   and live on the VM: `ip link set wg0 mtu 1280`, `MTU = 1280` in `wg0.conf`, backup
   `wg0.conf.bak-mtu`). Over the phone hotspot, large packets were lost: the dashboard stayed on
   "Loading" and TLS handshakes timed out. After the change, 10 of 10 console loads and the 297 KB
   dashboard script loaded.
2. The Mac's WireGuard extension was restarted (its socket was stuck after the Mac slept).
3. The admin password was reset by you (`ngfw.cli reset-password`), after two refused sign-ins (the
   second because an arrow key had put an escape code into the user name).

## Why not the college Wi-Fi

On the college Wi-Fi the WireGuard handshake completed (the VM recorded the Mac's new address and the
Mac received the reply) and then every data packet was dropped, while ordinary UDP test packets,
including ones shaped like WireGuard's, reached the VM. The network blocks WireGuard sessions. It was
not worked around; the phone hotspot is used instead.

## Not done

- No local VM (Multipass or UTM). It would avoid the Wi-Fi problem but cannot take the phone, and was
  not needed for the P0 items.
- IPv6 is not tunnelled; the demo is IPv4 only.
