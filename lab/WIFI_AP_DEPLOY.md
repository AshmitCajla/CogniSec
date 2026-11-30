> **Not tested in 1.2.0:** this environment has no Wi-Fi hardware. The setup script changes network
> interfaces, NAT and IP forwarding, so use it only on a dedicated test machine with console access.

# Wireless deployment — CogniSecure as a Wi-Fi access point (Linux kernel + hostapd)

This is the true wireless inline deployment: the firewall host **is** the Wi-Fi access point.
Clients join its SSID over the air and every packet they send routes *through* this host, where
CogniSecure inspects it and drops attackers in nftables. No special hardware beyond a Wi-Fi card
that supports **AP mode** and one uplink (Ethernet, or a second Wi-Fi adapter) for internet.

It uses only the Linux kernel's own facilities — `hostapd` (the AP/authenticator), `dnsmasq`
(DHCP/DNS for clients), kernel IP forwarding, and nftables (NAT + the firewall's enforcement).

```
        (( CogniNet ))  Wi-Fi
   victim/clients ─────────────►  wlan0 ┐
                                        ├─ CogniSecure host (AP + inline firewall) ─ eth0 ─► internet
   attacker (uplink side) ──────────────┘        forwards + inspects + drops
```

## Prerequisites
- Linux with a Wi-Fi card that supports AP mode. Check:
  ```bash
  iw list | grep -A10 "Supported interface modes" | grep -w AP      # must list "* AP"
  ```
- Packages: `sudo apt install -y hostapd dnsmasq iw nftables docker.io`
- A built image: `docker build -t cognisecure/ngfw:latest --build-arg TRAIN_AT_BUILD=0 .`

## Bring it up
```bash
# 1) Start the access point (sets wlan0 = 10.9.0.1, DHCP, NAT to the uplink)
sudo WLAN_IFACE=wlan0 UPLINK_IFACE=eth0 SSID=CogniNet PASSPHRASE='ChangeMe12345' \
     ./lab/wifi-ap/setup-ap.sh

# 2) Start the inline firewall bound to the Wi-Fi interface (another terminal)
# follow docs/NETWORK_DEPLOYMENT.md in gateway mode, with --interface wlan0
```
Clients now see the `CogniNet` network, join with the passphrase, and get a `10.9.0.x` lease.

## Demo the block
Two correct topologies — pick one:

**A. Attacker on the uplink side (recommended, cleanest).** Put the attacker PC on the wired
uplink LAN (or the internet side). It attacks a Wi-Fi client's address:
```bash
# from the attacker, against a victim that joined CogniNet (e.g. 10.9.0.23):
nmap -sS -p- 10.9.0.23
hydra -l user -P wordlist.txt ssh://10.9.0.23
```
The traffic is **routed** by the AP host, so it crosses the nftables `forward` chain and CogniSecure
inspects and drops it. Verify on the host:
```bash
sudo nft list table inet cognisecure        # shows: ip saddr <attacker> ... drop
```
Dashboard: `the HTTPS address you set up (see docs/NETWORK_DEPLOYMENT.md)`

**B. Attacker is also a Wi-Fi client (same SSID).** With `ap_isolate=0` (the default here),
same-subnet client-to-client frames are relayed by hostapd at L2 and may not traverse the IP
forward chain — so for a reliable east-west demo, either put the attacker on the uplink side
(topology A), or run the **host-firewall** mode and have the attacker hit the AP host itself
. This is an honest limitation of a single flat wireless segment, not of the
firewall — real deployments segment attacker and victim onto different interfaces/VLANs.

## Teardown
```bash
sudo WLAN_IFACE=wlan0 ./lab/wifi-ap/teardown-ap.sh
# stop the firewall: docker compose -f docker-compose.gateway.yml down
```

## For a 1–5 person team (small-scale production shape)
Leave the AP up; teammates join `CogniNet` and are protected while they work. For the production
pattern (a dedicated AP in bridge mode, firewall between AP and router), see `docs/NETWORK_DEPLOYMENT.md` —
same firewall container, wired upstream of the AP, which avoids the inter-client L2 caveat entirely
and scales past what one Wi-Fi radio can carry.

## Troubleshooting
- **hostapd exits immediately:** the card probably lacks AP mode, or `rfkill` is blocking it
  (`sudo rfkill unblock wifi`), or NetworkManager grabbed the interface (the script sets it
  unmanaged; confirm with `nmcli dev status`).
- **Clients join but have no internet:** check `sysctl net.ipv4.ip_forward` = 1 and that
  `UPLINK_IFACE` is your real uplink with a route out.
- **No flows on the dashboard:** confirm `CAP_IFACE=wlan0` matches the AP interface.
