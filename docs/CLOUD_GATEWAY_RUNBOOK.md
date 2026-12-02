# Cloud gateway runbook

## 1. Create the free VM (you)

1. Open <https://signup.cloud.oracle.com>. Sign up with your name, email, phone and a card. The card
   only verifies your identity: stay on the **Always Free** account, and **do not upgrade to Pay As
   You Go**. Choose a home region close to you, for example **India South (Hyderabad)** or **India West
   (Mumbai)**. You cannot change it later. Complete the CAPTCHA and two-step sign-in yourself.
2. Make an SSH key on the Mac (Terminal):
   ```bash
   ssh-keygen -t ed25519 -f ~/.ssh/cognisecure_oci -C cognisecure-oci
   ```
3. In the Oracle console: **Compute → Instances → Create instance**.
   * Image: **Canonical Ubuntu 24.04** (not Minimal).
   * Shape: **Ampere → VM.Standard.A1.Flex**, **2 OCPUs, 12 GB** (marked "Always Free-eligible";
     4 GB is the minimum that works).
   * Networking: the default new VCN with a **public subnet**, and **Assign a public IPv4 address**.
   * Add SSH keys: **Paste public key**, the contents of `~/.ssh/cognisecure_oci.pub`.
   * Boot volume: the default (about 47 GB) is free.
   * Click **Create**. If it says "Out of capacity", try another availability domain or later. Do not
     choose a paid shape.
4. Open the WireGuard port: **Instance → Subnet → Security list (Default) → Add Ingress Rules**:
   source `0.0.0.0/0`, **UDP**, destination port **51820**. Do not open 8080 or 8443.
5. **Send me** the public IPv4 address shown on the instance page (it is not committed anywhere).
   I will then check `ssh -i ~/.ssh/cognisecure_oci ubuntu@<ip>` and deploy.

## 2. Deploy

```bash
scripts/cloud-deploy.sh ubuntu@<public-ip> -i ~/.ssh/cognisecure_oci
```

You are asked once for the console administrator's password (12+ characters). The first build of the
image on the VM takes about 10 to 20 minutes. The Mac's WireGuard file is saved to
`~/CogniSecure-cloud/cognisecure-mac.conf` (mode 600).

## 3. Connect the Mac (you)

1. Install **WireGuard** from the Mac App Store (by WireGuard Development Team).
2. Open it → **Import Tunnel(s) from File…** → `~/CogniSecure-cloud/cognisecure-mac.conf`. macOS
   asks to add a VPN configuration: **Allow**.
3. Select the tunnel → **Activate**.
4. Expected: status **Active** and, within a few seconds, a recent **Latest handshake**.
5. Tell me it is active. I then check the handshake, your egress IP and the target.

To stop: **Deactivate** in the WireGuard app. Your normal connection returns at once.

## 4. Sign in to the console (you, on the Mac, with the VPN active)

1. Open <https://10.66.0.1:8443>. The browser warns about the certificate, because Caddy made it.
   Continue, or trust the root that `cloud-demo.sh` saves in `~/CogniSecure-cloud/console-root.crt`.
2. Sign in as the administrator. The console asks you to set up two-step sign-in. Scan the QR code
   with an authenticator app, enter the code, and **save the recovery codes**.
3. In Terminal:
   ```bash
   export CS_CLOUD_HOST=ubuntu@<public-ip> CS_CLOUD_KEY=~/.ssh/cognisecure_oci
   scripts/cloud-demo.sh login
   ```

## 5. Demonstrate

```bash
scripts/cloud-demo.sh preflight        # tunnel route, egress IP is the VM's, target reachable, handshake
scripts/cloud-demo.sh normal           # GET/POST to the target, HTTPS to a public site, DNS, sensor saw it
scripts/cloud-demo.sh attack           # asks "yes"; bounded scan of 10.88.0.2 only; waits for the approval request
```

Approve in the console (**Response → Approvals**), or run `scripts/cloud-demo.sh approve`. Then:

```bash
scripts/cloud-demo.sh verify-block     # kernel rule, counter rises, your request fails, the target logged nothing
scripts/cloud-demo.sh undo             # rollback, kernel rule gone, your request works again
scripts/cloud-demo.sh audit            # audit chain valid; detection -> approval -> undo
```

While the Mac is blocked, its **internet** through the tunnel is blocked too, because the block is on
its VPN address. The console and SSH still work, because forward-mode blocks never touch the gateway's
own input.

Packet captures on the gateway, for evidence:

```bash
ssh -i ~/.ssh/cognisecure_oci ubuntu@<ip> 'sudo timeout 20 tcpdump -ni wg0 -c 40 host 10.88.0.2'
ssh -i ~/.ssh/cognisecure_oci ubuntu@<ip> 'sudo timeout 20 tcpdump -ni cs-lab0 -c 40 port 8080'
ssh -i ~/.ssh/cognisecure_oci ubuntu@<ip> 'sudo conntrack -L -s 10.66.0.2 2>/dev/null | head'
```

On the Mac: `sudo tcpdump -ni utun<N> host 10.88.0.2`. The number comes from
`route -n get 10.88.0.2`.

## 6. The phone (you)

On the VM, show the QR code only when you are ready to scan it:

```bash
ssh -t -i ~/.ssh/cognisecure_oci ubuntu@<ip> 'sudo qrencode -t ansiutf8 < /root/cognisecure-clients/phone.conf'
```

In the WireGuard app on the phone: **+ → Create from QR code**, then activate it. Clear the terminal
afterwards (the QR code holds the phone's private key). Check that it appears as its own peer:

```bash
ssh -i ~/.ssh/cognisecure_oci ubuntu@<ip> sudo bash /opt/cognisecure-cloud/cloud-gateway-verify.sh
```

Then open `http://10.88.0.2:8080` on the phone. While the Mac is blocked, the phone still works,
because only the Mac's address is blocked.

## Troubleshooting

| Symptom | Check |
|---|---|
| No handshake | UDP 51820 in the Oracle security list; `sudo wg show` on the VM; the endpoint IP in the file |
| Handshake but no internet | `cloud-gateway-verify.sh`: forwarding, `cs_gateway`, NAT counter |
| Target unreachable | `systemctl status cs-lab-target`; `ip -n cslab addr` |
| Console unreachable | VPN active? `docker ps` on the VM; Caddy logs: `docker logs cs-cloud-console` |
| No approval request after the attack | `docker logs cs-cloud-gateway`; the automation mode in the console (Control) must be **supervised** |
| Locked out of the console | `docker exec -it cs-cloud-gateway python -m ngfw.cli reset-mfa admin --env /var/lib/cognisecure/cs.env` (or a recovery code) |
| Emergency: remove every CogniSecure rule | `docker exec cs-cloud-gateway python -m ngfw.cli emergency-stop --env /var/lib/cognisecure/cs.env` |
