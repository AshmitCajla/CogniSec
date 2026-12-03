#!/usr/bin/env bash
# NAT and forwarding policy for the cloud gateway. It owns ONE nftables table, "inet cs_gateway",
# and a few iptables ACCEPT rules marked with the comment "cs-gateway". It never flushes the
# ruleset, never touches CogniSecure's own table ("inet cognisecure"), and never changes SSH.
#
#   gateway-firewall.sh up      install or refresh (idempotent)
#   gateway-firewall.sh down    remove exactly what "up" added
#   gateway-firewall.sh show    print the table
#
# Policy (forwarding, evaluated after CogniSecure's chains at priority -10 and 0):
#   VPN clients (wg0)   -> internet (WAN)          allowed, NATed to the VM's address
#   VPN clients (wg0)   -> private lab (cs-lab0)   allowed
#   VPN client          -> other VPN client        dropped
#   internet / lab      -> anything, new           dropped (replies to the above are allowed)
# Input: the console (8443) only on wg0 (and lo, for checks on the VM itself). WireGuard 51820/udp and SSH 22/tcp stay open.
# WireGuard is also reachable on WG_ALT_PORTS (default udp 443 and 53), redirected to 51820.
set -euo pipefail
CONF=/opt/cognisecure-cloud/gateway.conf
[ -r "$CONF" ] && . "$CONF"
WAN="${WAN:-$(ip -4 route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')}"
[ -n "$WAN" ] || { echo "no WAN interface (no IPv4 default route)" >&2; exit 1; }
VPN=10.66.0.0/24; LAB=10.88.0.0/24; WGPORT="${WGPORT:-51820}"
# Extra UDP ports that also reach WireGuard, for networks (campus or office Wi-Fi) that block 51820.
# They need the same ports opened in the cloud firewall (Azure NSG, Oracle security list).
WG_ALT_PORTS="${WG_ALT_PORTS-443 53}"
ALT_SET=$(echo $WG_ALT_PORTS | sed 's/ /, /g')
ALT_CHAIN=""
[ -n "$ALT_SET" ] && ALT_CHAIN="chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    iifname \"$WAN\" udp dport { $ALT_SET } counter redirect to :$WGPORT comment \"wireguard-alt-ports\"
  }"

ipt() {  # add an iptables rule once, at the top of its chain, if that chain exists
  local chain=$1; shift
  iptables -C "$chain" "$@" -m comment --comment cs-gateway 2>/dev/null \
    || iptables -I "$chain" 1 "$@" -m comment --comment cs-gateway
}

up() {
  nft -f - <<NFT
table inet cs_gateway
delete table inet cs_gateway
table inet cs_gateway {
  chain input {
    type filter hook input priority 10; policy accept;
    iifname "wg0" tcp dport 8443 accept
    iifname "lo" tcp dport 8443 accept comment "the gateway's own checks"
    tcp dport 8443 counter drop comment "console only over the VPN"
  }
  chain forward {
    type filter hook forward priority 10; policy drop;
    # Mobile and hotspot paths often carry less than 1500 bytes: keep forwarded TCP within the tunnel MTU
    iifname "wg0" tcp flags syn tcp option maxseg size set rt mtu
    oifname "wg0" tcp flags syn tcp option maxseg size set rt mtu
    ct state established,related accept
    iifname "wg0" oifname "$WAN" ip saddr $VPN counter accept comment "vpn-to-internet"
    iifname "wg0" oifname "cs-lab0" ip saddr $VPN ip daddr $LAB counter accept comment "vpn-to-lab"
    counter comment "dropped-by-gateway-policy"
  }
  $ALT_CHAIN
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "$WAN" ip saddr $VPN counter masquerade comment "vpn-nat"
  }
}
NFT
  # Ubuntu images on Oracle reject everything but SSH in iptables, and Docker sets FORWARD to
  # drop. A packet must be accepted by every base chain, so open exactly what the policy above allows.
  if command -v iptables >/dev/null; then
    ipt INPUT -i lo -j ACCEPT
    ipt INPUT -p udp --dport "$WGPORT" -j ACCEPT
    ipt INPUT -i wg0 -p tcp --dport 8443 -j ACCEPT
    ipt INPUT -i wg0 -p icmp -j ACCEPT
    ipt INPUT -i cs-lab0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    ipt FORWARD -i wg0 -j ACCEPT
    ipt FORWARD -o wg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  fi
  echo "cs_gateway installed (WAN=$WAN, WireGuard on udp $WGPORT${ALT_SET:+ and $ALT_SET})"
}

down() {
  nft delete table inet cs_gateway 2>/dev/null || true
  if command -v iptables >/dev/null; then
    for chain in INPUT FORWARD; do
      while n=$(iptables -L "$chain" --line-numbers -n | awk '/cs-gateway/{print $1; exit}') && [ -n "$n" ]; do
        iptables -D "$chain" "$n"
      done
    done
  fi
  echo "cs_gateway removed"
}

case "${1:-show}" in
  up) up ;;
  down) down ;;
  show) nft list table inet cs_gateway ;;
  *) echo "usage: $0 up|down|show" >&2; exit 2 ;;
esac
