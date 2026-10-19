#!/usr/bin/env bash
# Tear down the CogniSecure Wi-Fi AP and restore normal networking.
#   sudo WLAN_IFACE=wlan0 ./lab/wifi-ap/teardown-ap.sh
set -uo pipefail
WLAN_IFACE="${WLAN_IFACE:-wlan0}"
RUN=/run/cognisecure-ap
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)"; exit 1; }

echo "==> Stopping hostapd + dnsmasq"
[ -f "$RUN/hostapd.pid" ] && kill "$(cat "$RUN/hostapd.pid")" 2>/dev/null || pkill hostapd 2>/dev/null || true
[ -f "$RUN/dnsmasq.pid" ] && kill "$(cat "$RUN/dnsmasq.pid")" 2>/dev/null || true

echo "==> Removing NAT rules"
if command -v nft >/dev/null; then
  nft list table ip cognisecure_nat >/dev/null 2>&1 && nft delete table ip cognisecure_nat || true
fi

echo "==> Releasing $WLAN_IFACE"
ip addr flush dev "$WLAN_IFACE" 2>/dev/null || true
ip link set "$WLAN_IFACE" down 2>/dev/null || true
if command -v nmcli >/dev/null; then nmcli dev set "$WLAN_IFACE" managed yes 2>/dev/null || true; fi

echo "==> Done. (IP forwarding left enabled; 'sudo sysctl -w net.ipv4.ip_forward=0' to disable.)"
echo "    Restart your normal Wi-Fi via NetworkManager if it did not return automatically."
rm -rf "$RUN" 2>/dev/null || true
