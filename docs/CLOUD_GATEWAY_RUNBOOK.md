# Cloud gateway runbook

## 1. Create the free VM (you)

**No credit card?** Use **Azure for Students** (1a) instead of Oracle (1b).

### 1a. Azure for Students (no card; verified with your college email)

1. <https://azure.microsoft.com/free/students/> → sign up with the college email.
2. **Virtual machines → Create → Azure virtual machine** (not the "Free services" form, which may
   create the VM without a public IP). Ubuntu Server 24.04, SSH public key `~/.ssh/cognisecure_oci.pub`,
   inbound SSH only. Pick a region the subscription allows (a policy error names it otherwise).
   A 1 GB size works with `--prebuilt` (section 2); 4 GB builds on the VM.
3. In Cloud Shell (Bash), give it a public IP if it has none, and open WireGuard on 51820, 443 and 53:
   ```bash
   G=<resource-group>; VM=<vm-name>
   NIC_ID=$(az vm show -g $G -n $VM --query "networkProfile.networkInterfaces[0].id" -o tsv)
   NSG=$(az network nic show --ids $NIC_ID --query "networkSecurityGroup.id" -o tsv); NSG=${NSG##*/}
   az network nsg rule create -g $G --nsg-name $NSG -n wireguard --priority 1110 --direction Inbound --access Allow --protocol Udp --destination-port-ranges 51820 443 53 -o none
   az vm show -d -g $G -n $VM --query publicIps -o tsv
   ```
4. The user name is `azureuser`. **Stop** the VM when not in use, to save the credit.

### 1b. Oracle Cloud Always Free (needs a card for verification)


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
   source `0.0.0.0/0`, **UDP**, destination port **51820** (also 443 and 53, for networks that block
   51820). Do not open 8080 or 8443.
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

If your Wi-Fi blocks UDP 51820 (handshake never completes), or the VM is in a region where a service
you need (for example Claude) is unavailable, make a variant first:

```bash
scripts/cloud-client-conf.py ~/CogniSecure-cloud/cognisecure-mac.conf --port 443 \
    --exclude 160.79.104.0/23 --exclude-endpoint -o ~/CogniSecure-cloud/cs-gw2.conf
```

and import that file instead. Only one tunnel can be active at a time.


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
ssh -t -i ~/.ssh/cognisecure_oci ubuntu@<ip> "sudo sed 's/:51820\$/:443/' /root/cognisecure-clients/phone.conf | qrencode -t ansiutf8"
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
| No handshake | UDP 51820 (or 443/53) in the cloud firewall; `sudo wg show` on the VM; `sudo tcpdump -ni eth0 udp port 51820 or udp port 443` on the VM while you activate. Nothing arriving: your network blocks the port, use `--port 443` |
| Tunnel active but nothing works, after excluding ranges | Exclude the gateway itself too (`--exclude-endpoint`) |
| "No new approval request" after the attack | Older pending AI proposals for the same device absorb new ones for an hour: reject them (Response → Approvals) and run `attack` again |
| Handshake but no internet | `cloud-gateway-verify.sh`: forwarding, `cs_gateway`, NAT counter |
| Target unreachable | `systemctl status cs-lab-target`; `ip -n cslab addr` |
| Console unreachable | VPN active? `docker ps` on the VM; Caddy logs: `docker logs cs-cloud-console` |
| No approval request after the attack | `docker logs cs-cloud-gateway`; the automation mode in the console (Control) must be **supervised** |
| Locked out of the console | `docker exec -it cs-cloud-gateway python -m ngfw.cli reset-mfa admin --env /var/lib/cognisecure/cs.env` (or a recovery code) |
| Emergency: remove every CogniSecure rule | `docker exec cs-cloud-gateway python -m ngfw.cli emergency-stop --env /var/lib/cognisecure/cs.env` |
