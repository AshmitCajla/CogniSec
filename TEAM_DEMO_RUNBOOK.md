# CogniSecure v2.0.0-rc2 — team demonstration runbook

About 5–10 minutes. Everything runs on your Mac; the gateway is the Azure Linux VM.

## Before the team arrives (5 minutes)

1. **Network.** Put the Mac on your **phone's hotspot**. The college Wi-Fi drops WireGuard after the
   handshake, so the tunnel does not work there.
2. **Tunnel.** WireGuard app → **cs-gw2** → **Activate**. It sends all IPv4 traffic through the gateway
   except Anthropic's range and the gateway's own address, so Claude and SSH keep working.
3. **Check** (Terminal, in `~/Desktop/Capstone/cognisecure-ngfw`):
   ```bash
   scripts/team-demo-reset.sh
   ```
   Expected: `kernel rules for this Mac (10.66.0.2): none`.
4. **Dashboard.** Open <https://10.66.0.1:8443> (accept the certificate warning: the gateway made the
   certificate). Sign in as `admin` with your password and authenticator code. Type the user name;
   do not use the arrow keys in the prompt.

## The demonstration

One command, in Terminal:

```bash
scripts/team-demo.sh
```

| What happens | What you say or do |
|---|---|
| It signs in, if the session is old (`admin`, password, code) | "Two-step sign-in is required for administrators." |
| Preflight: route through the tunnel, egress address is the gateway's, target reachable, handshake | Show the WireGuard app: **Active**, latest handshake |
| Gateway health on the Linux VM: NFQUEUE bound, container healthy, AI enforcement off | "Every packet the Mac forwards is inspected inline on a real Linux kernel." |
| Normal traffic: 20 requests to `http://10.88.0.2:8080`, HTTPS to a public site, DNS | Dashboard → **Devices**: 10.66.0.2 is there |
| It asks `Type "yes"` | Type `yes`. A bounded scan of the private target only (ports 1–200, 40/s, 30 s at most) |
| Detection and an approval request; **nothing is blocked yet**, the Mac still reaches the target | Dashboard → **Response (SOAR)** → *Waiting for approval*: block_source, PORTSCAN, 10.88.0.2 |
| It waits for you | Click **Approve** in the dashboard |
| Kernel rule read back over SSH (`ip saddr 10.66.0.2 counter ... drop`), counter rises, packet capture shows the SYN on `wg0` and nothing on the lab side, the target logged nothing, the console still answers | "The block is in the Linux kernel, not just in the dashboard." |
| Undo, kernel rule gone, the Mac reaches the target again | Dashboard → *Incident response*: stages up to *Removed* |
| Audit chain verified; detection → approval → undo | Dashboard → **Audit and compliance** |

The script prints `RESULT: PASS` at the end. Evidence: `~/CogniSecure-cloud/results/team-demo-*.json`.

## Show the firewall yourself (optional)

While blocked (between Approve and the undo), in a second Terminal:

```bash
. ~/CogniSecure-cloud/demo.env; ssh -i "$CS_CLOUD_KEY" "$CS_CLOUD_HOST" sudo nft list chain inet cognisecure forward
```

```bash
curl -m 3 http://10.88.0.2:8080/health
```

The first shows the drop rule and its counter; the second times out.

## If something goes wrong

| Problem | Do this |
|---|---|
| A step stopped (`STOPPED: ...`) because the link dropped | `scripts/team-demo.sh --from wait-approval` (or `--from verify-block`, `--from undo`, `--from audit`) |
| `the session expired` | `scripts/team-demo.sh login`, then continue with `--from` |
| Sign-in refused | Type the user name again without arrow keys. If you forgot the password: `. ~/CogniSecure-cloud/demo.env; ssh -t -i "$CS_CLOUD_KEY" "$CS_CLOUD_HOST" sudo docker exec -it cs-cloud-gateway python -m ngfw.cli reset-password admin --env /var/lib/cognisecure/cs.env` (also unlocks; signs everyone out) |
| Dashboard stuck on "Loading" | Sign out and in again; check the tunnel is Active |
| Tunnel Active but nothing loads | WireGuard: Deactivate, then Activate. Still nothing: you are probably on a network that blocks WireGuard; use the hotspot |
| The Mac is left blocked | `scripts/team-demo-reset.sh` (undoes only the demo's block). Last resort: `ssh ... sudo docker exec cs-cloud-gateway python -m ngfw.cli emergency-stop --env /var/lib/cognisecure/cs.env` |
| Anything else | Deactivate the tunnel: the Mac's normal connection returns at once |

Gateway checks at any time:

```bash
. ~/CogniSecure-cloud/demo.env; ssh -i "$CS_CLOUD_KEY" "$CS_CLOUD_HOST" sudo bash /opt/cognisecure-cloud/cloud-gateway-verify.sh
```

## Addresses

| What | Address |
|---|---|
| Gateway (WireGuard) | 10.66.0.1; public address in `~/CogniSecure-cloud/demo.env` (not in the repository) |
| Mac | 10.66.0.2 |
| Phone | 10.66.0.3 (QR: `docs/CLOUD_GATEWAY_RUNBOOK.md`, step 6) |
| Private target | `http://10.88.0.2:8080` (network 10.88.0.0/24, namespace `cslab` on the gateway) |
| Dashboard | <https://10.66.0.1:8443> (VPN only) |
