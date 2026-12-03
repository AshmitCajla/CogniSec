#!/usr/bin/env bash
# Add one more WireGuard client to the gateway, for example a second laptop used for live attacks.
#
#   sudo bash /opt/cognisecure-cloud/add-peer.sh NAME 10.66.0.N [--full] [--port 443]
#
# Default: a lab-only tunnel (AllowedIPs 10.66.0.1/32, 10.88.0.0/24): the device reaches the gateway and
# the private target through the VPN, and keeps its own internet connection. --full sends all its IPv4
# through the gateway. The peer is added live (no restart) and kept in /etc/wireguard/peers.d, which the
# installer includes on every run. The client file goes to /root/cognisecure-clients/NAME.conf (mode 600,
# it holds the client's private key). Remove with: sudo bash add-peer.sh NAME --remove
set -euo pipefail
umask 077
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
NAME=${1:?name}; shift
[[ "$NAME" =~ ^[a-z0-9-]{1,20}$ ]] || { echo "name: lowercase letters, digits and dashes" >&2; exit 2; }
[[ "$NAME" =~ ^(mac|phone)$ ]] && { echo "mac and phone belong to the installer" >&2; exit 2; }
D=/etc/wireguard/peers.d K=/etc/wireguard/clients
install -d -m 700 "$D" "$K" /root/cognisecure-clients
if [ "${1:-}" = --remove ]; then
  [ -f "$K/$NAME.key" ] && wg set wg0 peer "$(wg pubkey < "$K/$NAME.key")" remove || true
  rm -f "$D/$NAME.conf" "$K/$NAME.key" "$K/$NAME.psk" "/root/cognisecure-clients/$NAME.conf"
  echo "removed $NAME"; exit 0
fi
ADDR=${1:?address 10.66.0.N}; shift
[[ "$ADDR" =~ ^10\.66\.0\.([4-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-4])$ ]] || { echo "address must be 10.66.0.4-254" >&2; exit 2; }
FULL=0 PORT=443
while [ $# -gt 0 ]; do case "$1" in --full) FULL=1; shift ;; --port) PORT=$2; shift 2 ;; *) echo "unknown $1" >&2; exit 2 ;; esac; done
if grep -rqs "AllowedIPs = $ADDR/32" /etc/wireguard/wg0.conf "$D" \
   && ! grep -qs "^# $NAME$" "$D/$NAME.conf" /etc/wireguard/wg0.conf; then
  echo "$ADDR is already used by another peer" >&2; exit 2
fi
PUBIP=$(sed -n 's/^PUBLIC_IP=//p' /opt/cognisecure-cloud/gateway.conf 2>/dev/null || true)
[ -n "$PUBIP" ] || PUBIP=$(grep -m1 '^Endpoint' /root/cognisecure-clients/mac.conf | sed 's/Endpoint = //; s/:.*//')
[ -s "$K/$NAME.key" ] || wg genkey > "$K/$NAME.key"
[ -s "$K/$NAME.psk" ] || wg genpsk > "$K/$NAME.psk"
PUB=$(wg pubkey < "$K/$NAME.key")
printf '[Peer]\n# %s\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s/32\n' "$NAME" "$PUB" "$(cat "$K/$NAME.psk")" "$ADDR" > "$D/$NAME.conf"
wg set wg0 peer "$PUB" preshared-key "$K/$NAME.psk" allowed-ips "$ADDR/32"
grep -q "^# $NAME$" /etc/wireguard/wg0.conf || cat "$D/$NAME.conf" >> /etc/wireguard/wg0.conf
ALLOWED=$([ "$FULL" = 1 ] && echo "0.0.0.0/0" || echo "10.66.0.1/32, 10.88.0.0/24")
cat > "/root/cognisecure-clients/$NAME.conf" <<CONF
# CogniSecure gateway client: $NAME ($ADDR). $([ "$FULL" = 1 ] && echo "Full IPv4 tunnel." || echo "Lab only: the gateway and 10.88.0.0/24.") Holds a private key.
[Interface]
PrivateKey = $(cat "$K/$NAME.key")
Address = $ADDR/32
MTU = 1280

[Peer]
PublicKey = $(wg pubkey < /etc/wireguard/server.key)
PresharedKey = $(cat "$K/$NAME.psk")
Endpoint = $PUBIP:$PORT
AllowedIPs = $ALLOWED
PersistentKeepalive = 25
CONF
echo "added $NAME as $ADDR ($([ "$FULL" = 1 ] && echo full || echo lab-only) tunnel); client file /root/cognisecure-clients/$NAME.conf"
