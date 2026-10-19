#!/usr/bin/env bash
# Turn this Linux machine into a Wi-Fi access point whose traffic is inspected by CogniSecure.
# Clients that join the SSID route through this host; the firewall sits inline on the IP forward
# path and drops attackers in nftables. This is the "firewall IS the access point" deployment
# (USAGE.md 4a) — a genuine *wireless* inline firewall using only the Linux kernel + hostapd.
#
#   sudo WLAN_IFACE=wlan0 UPLINK_IFACE=eth0 SSID=CogniNet PASSPHRASE='ChangeMe12345' \
#        ./lab/wifi-ap/setup-ap.sh
#
# Then (another terminal):  docker compose -f lab/docker-compose.gateway.yml up --build
# Teardown:                 sudo ./lab/wifi-ap/teardown-ap.sh
set -euo pipefail

WLAN_IFACE="${WLAN_IFACE:-wlan0}"
UPLINK_IFACE="${UPLINK_IFACE:-eth0}"
SSID="${SSID:-CogniNet}"
PASSPHRASE="${PASSPHRASE:-}"
CHANNEL="${CHANNEL:-6}"
AP_ADDR="${AP_ADDR:-10.9.0.1}"
AP_CIDR="${AP_CIDR:-24}"
AP_SUBNET="${AP_SUBNET:-10.9.0.0/24}"
DHCP_RANGE="${DHCP_RANGE:-10.9.0.10,10.9.0.100,12h}"
HERE="$(cd "$(dirname "$0")" && pwd)"
RUN=/run/cognisecure-ap

[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)"; exit 1; }
if [ -z "$PASSPHRASE" ] || [ "${#PASSPHRASE}" -lt 8 ]; then
  echo "Set PASSPHRASE to at least 8 characters (WPA2 requirement)."; exit 1
fi

echo "==> Checking tools"
for t in hostapd dnsmasq iw ip sysctl; do
  command -v "$t" >/dev/null || { echo "missing: $t  (apt install hostapd dnsmasq iw)"; exit 1; }
done
NFT=""; command -v nft >/dev/null && NFT=1 || command -v iptables >/dev/null || {
  echo "need nft or iptables for NAT"; exit 1; }

echo "==> Verifying $WLAN_IFACE supports AP mode"
if ! iw list 2>/dev/null | grep -A10 "Supported interface modes" | grep -qw AP; then
  echo "WARNING: could not confirm AP mode on your Wi-Fi card. If hostapd fails, the card"
  echo "         likely lacks AP support — use a different adapter or deployment (USAGE.md 4b/4c)."
fi

mkdir -p "$RUN"
echo "==> Releasing $WLAN_IFACE from NetworkManager / wpa_supplicant"
if command -v nmcli >/dev/null; then nmcli dev set "$WLAN_IFACE" managed no || true; fi
systemctl stop wpa_supplicant 2>/dev/null || true
pkill -f "wpa_supplicant.*$WLAN_IFACE" 2>/dev/null || true

echo "==> Configuring $WLAN_IFACE as gateway $AP_ADDR/$AP_CIDR"
ip link set "$WLAN_IFACE" down || true
ip addr flush dev "$WLAN_IFACE" || true
ip addr add "$AP_ADDR/$AP_CIDR" dev "$WLAN_IFACE"
ip link set "$WLAN_IFACE" up

echo "==> Rendering hostapd + dnsmasq configs"
sed -e "s/__IFACE__/$WLAN_IFACE/" -e "s/__SSID__/$SSID/" -e "s/__CHANNEL__/$CHANNEL/" \
    -e "s/__PASSPHRASE__/$PASSPHRASE/" "$HERE/hostapd.conf.template" > "$RUN/hostapd.conf"
chmod 600 "$RUN/hostapd.conf"
sed -e "s/__IFACE__/$WLAN_IFACE/" -e "s#__DHCP_RANGE__#$DHCP_RANGE#" -e "s/__AP_ADDR__/$AP_ADDR/" \
    "$HERE/dnsmasq.conf.template" > "$RUN/dnsmasq.conf"

echo "==> Enabling IP forwarding + NAT ($AP_SUBNET -> $UPLINK_IFACE)"
sysctl -w net.ipv4.ip_forward=1 >/dev/null
if [ -n "$NFT" ]; then
  nft list table ip cognisecure_nat >/dev/null 2>&1 && nft delete table ip cognisecure_nat
  nft add table ip cognisecure_nat
  nft add chain ip cognisecure_nat post '{ type nat hook postrouting priority 100 ; }'
  nft add rule ip cognisecure_nat post ip saddr "$AP_SUBNET" oifname "$UPLINK_IFACE" masquerade
else
  iptables -t nat -C POSTROUTING -s "$AP_SUBNET" -o "$UPLINK_IFACE" -j MASQUERADE 2>/dev/null \
    || iptables -t nat -A POSTROUTING -s "$AP_SUBNET" -o "$UPLINK_IFACE" -j MASQUERADE
fi

echo "==> Starting dnsmasq (DHCP/DNS for clients)"
pkill -F "$RUN/dnsmasq.pid" 2>/dev/null || true
dnsmasq --conf-file="$RUN/dnsmasq.conf" --pid-file="$RUN/dnsmasq.pid"

echo "==> Starting hostapd (AP '$SSID' on $WLAN_IFACE, channel $CHANNEL)"
hostapd -B -P "$RUN/hostapd.pid" "$RUN/hostapd.conf"

cat <<EOF

==> Access point '$SSID' is up on $WLAN_IFACE (gateway $AP_ADDR).
    Clients that join '$SSID' get a $AP_SUBNET address and route through this host.

Next: start the inline firewall so client traffic is inspected and attackers are dropped:
    CAP_IFACE=$WLAN_IFACE docker compose -f lab/docker-compose.gateway.yml up --build
  (the gateway compose runs forward mode + nft enforcement on this host's stack)

Dashboard once up:  http://$AP_ADDR:8000/attack
Teardown:           sudo ./lab/wifi-ap/teardown-ap.sh
EOF
