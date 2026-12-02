# Cloud gateway security

## What is reachable from the internet

| Port | Service | Who |
|---|---|---|
| 22/tcp | SSH | Key only (Oracle's default image). The installer does not change sshd |
| 51820/udp | WireGuard | Only peers with a configured key and preshared key get any traffic through |
| 443/udp, 53/udp | WireGuard (same service) | Redirected to 51820 by `gateway-firewall.sh`, for networks that block 51820. Nothing else listens on them. Set `WG_ALT_PORTS=""` in `gateway.conf` to turn them off |

Nothing else is opened. The console is bound to `10.66.0.1:8443` and accepted only on `wg0`. The API
listens on `127.0.0.1:8000`. The target has no listener in the VM's own namespace, and the forward
policy drops anything entering the lab except from the VPN.

## Keys and secrets

| Secret | Where | Protection |
|---|---|---|
| WireGuard server key, client keys, preshared keys | `/etc/wireguard` | root, 0600 |
| Client files (they contain the client's private key) | VM `/root/cognisecure-clients/`, Mac `~/CogniSecure-cloud/` | 0600 in 0700 folders; never in the repository |
| CogniSecure secrets (JWT, audit key, MFA key, metrics token) | VM `/var/lib/cognisecure/cs.env` | root, 0600; generated on the VM |
| Administrator password | Nowhere | Typed into `cloud-deploy.sh`, passed over SSH on standard input to `ngfw.cli setup` |
| Console session for the demo | Mac `~/CogniSecure-cloud/session.json` | 0600; expires like a console session; `rm` it to sign out locally |

The scripts never print private keys. The phone's QR code is printed only when you run that command
yourself. `.gitignore` already excludes `.env`, `*.pem` and `*.key`. No cloud credential is used by
any script: you sign in to Oracle in your browser, and the deployment uses only SSH.

## Who can block what

* Blocking needs a person: `supervised` mode queues every block or rate limit, and approving needs
  the **analyst** role. Changing the automation mode needs **admin**. Administrators must use two-step
  sign-in.
* The AI only recommends (`NGFW_ML_ENFORCE=0`). Its recommendations go into the same approval queue
  and are marked as AI recommendations.
* Blocks act only on forwarded traffic. The gateway's own SSH, WireGuard and console are never
  blocked, and `10.66.0.1` is a management address.

## Traffic generation

`deploy/cloud/trafficgen.py` refuses every destination outside `10.88.0.0/24` before it sends a packet.
It also caps the rate (scan at most 100/s, bursts at most 50/s) and stops after 60 seconds at most.
`cloud-demo.sh attack` asks you to type "yes". Nothing is ever sent to a public address as an attack.
The only public requests are ordinary ones: an HTTPS page and DNS in `normal`, and the egress-IP check
(`checkip.amazonaws.com`).

## Known risks

* **Fail-open.** If CogniSecure stops, traffic is forwarded uninspected. Existing blocks remain.
* **A stolen client file** lets someone join the VPN as that client. To revoke it, delete the
  `[Peer]` from `/etc/wireguard/wg0.conf` and run `systemctl restart wg-quick@wg0`. Re-running the
  installer recreates a peer only if its key file is missing.
* **Shared address.** A block is on a VPN address. Everything that client does through the tunnel is
  blocked until the undo.
* **IPv6 is not tunnelled** (see the deployment guide).
* **The AI flags ordinary traffic.** On the real gateway it proposed "DOS" for DNS and web traffic and
  "PORTSCAN" for Apple push servers, several times an hour per device. With `NGFW_ML_ENFORCE=0` and
  `supervised` none of it is enforced, but every proposal is an analyst question, and a pending one
  absorbs later proposals for the same source for an hour (the request shows them under "Seen again").
  Reject what you do not want before a demonstration.
* **Split tunnel by choice.** Client files made with `cloud-client-conf.py --exclude` keep the named
  ranges (for example Anthropic's, if the VM is in a region where Claude is unavailable) and the
  gateway's own address out of the tunnel. That traffic is not inspected.
* **No independent security test** of this deployment has been done.
* **Oracle can reclaim** idle Always Free VMs, and can change the free limits.
