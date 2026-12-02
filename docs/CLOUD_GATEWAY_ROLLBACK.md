# Cloud gateway rollback

From the smallest change to the largest. Each step leaves SSH alone.

| To undo | Command (on the VM unless noted) |
|---|---|
| One approved block | Console **Response → Undo**, or on the Mac: `scripts/cloud-demo.sh undo` |
| Every CogniSecure rule, now | `docker exec cs-cloud-gateway python -m ngfw.cli emergency-stop --env /var/lib/cognisecure/cs.env` (re-enable with `resume`) |
| The Mac's VPN | Deactivate the tunnel in the WireGuard app |
| One client's access | Remove its `[Peer]` from `/etc/wireguard/wg0.conf`, then `sudo systemctl restart wg-quick@wg0` |
| CogniSecure only | `sudo docker compose -p cscloud down` (the project name from `deploy/cloud/docker-compose.cloud.yml`). Forwarding continues uninspected; its kernel table stays until `nft delete table inet cognisecure` |
| NAT and forwarding policy | `sudo /opt/cognisecure-cloud/gateway-firewall.sh down` (removes table `inet cs_gateway` and the iptables rules marked `cs-gateway`) |
| The private target | `sudo systemctl disable --now cs-lab-target cs-lab-netns` |
| Everything the installer added | `sudo bash /opt/cognisecure-cloud/uninstall.sh` (keeps data and keys), or with `--purge` |
| The VM | Oracle console: **Instance → More actions → Terminate**, and delete its boot volume. Nothing is billed for Always Free resources, but this ends the free tier use |

The Mac keeps `~/CogniSecure-cloud/` (the client file, the console CA, the demo session and evidence).
Delete it with `rm -rf ~/CogniSecure-cloud` after removing the tunnel from the WireGuard app.

## What has been tested

* `gateway-firewall.sh up` twice and then `down`, and `lab-netns.sh up` twice and then `down`, on a
  real kernel (Ubuntu 24.04 container). Afterwards no `cs_gateway` table, no `cs-gateway` iptables
  rules, no namespace and no veth remained.
* `uninstall.sh` as a whole has **not** been run on a real VM yet.
