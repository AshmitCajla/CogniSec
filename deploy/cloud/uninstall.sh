#!/usr/bin/env bash
# Remove the CogniSecure cloud gateway from the VM. Run as root. Removes exactly what
# gateway-install.sh added; the VM's own SSH, routes and other firewall rules are left alone.
#
#   sudo bash /opt/cognisecure-cloud/uninstall.sh            stop and remove everything except data and keys
#   sudo bash /opt/cognisecure-cloud/uninstall.sh --purge    also delete data, audit log and WireGuard keys
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
HERE=/opt/cognisecure-cloud
echo "== CogniSecure"
[ -f "$HERE/docker-compose.cloud.yml" ] && docker compose -f "$HERE/docker-compose.cloud.yml" down --remove-orphans
# CogniSecure's table: only if the service is gone (the emergency stop is the live way to clear it)
nft list table inet cognisecure >/dev/null 2>&1 && nft delete table inet cognisecure && echo "table inet cognisecure removed"
echo "== lab and policy"
for u in cs-lab-target cs-gateway-firewall cs-lab-netns; do systemctl disable --now "$u" 2>/dev/null; rm -f "/etc/systemd/system/$u.service"; done
systemctl daemon-reload
"$HERE/gateway-firewall.sh" down 2>/dev/null || true
"$HERE/lab-netns.sh" down 2>/dev/null || true
echo "== WireGuard"
systemctl disable --now wg-quick@wg0 2>/dev/null
rm -f /etc/sysctl.d/90-cognisecure-gateway.conf && sysctl -q -w net.ipv4.ip_forward=0
if [ -f /swapfile-cognisecure ]; then
  swapoff /swapfile-cognisecure 2>/dev/null; sed -i '\#^/swapfile-cognisecure #d' /etc/fstab; rm -f /swapfile-cognisecure
fi
if [ "${1:-}" = --purge ]; then
  rm -rf /etc/wireguard/wg0.conf /etc/wireguard/server.key /etc/wireguard/clients /root/cognisecure-clients \
         /var/lib/cognisecure /var/lib/cognisecure-caddy /opt/cognisecure-src
  docker image rm cognisecure/ngfw:cloud 2>/dev/null
  echo "data, audit log, keys, source and image deleted"
else
  echo "kept: /var/lib/cognisecure (state, audit log), /etc/wireguard keys, client files, the image"
fi
echo "== check"
nft list tables; wg show 2>/dev/null | head -1; ss -Htln 'sport = :22' | head -1
echo "SSH still listening; done. (Packages installed by the installer were left in place.)"
