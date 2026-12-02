# Runs INSIDE a throwaway Ubuntu 24.04 container that plays the cloud VM (scripts/cloud-gateway-selftest.sh).
# It installs the real deploy/cloud firewall, lab namespace and target, behind Oracle's own iptables
# rules, and a REAL WireGuard tunnel to a namespace "mac" that plays the VPN client.
set -u
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null && apt-get install -y -qq nftables iptables iproute2 python3 curl util-linux procps wireguard-tools conntrack >/dev/null 2>&1
mkdir -p /opt/cognisecure-cloud && cp /src/* /opt/cognisecure-cloud/ && chmod +x /opt/cognisecure-cloud/*.sh

# Oracle-like iptables: established first, then reject; Docker-like FORWARD drop
# Oracle Ubuntu image's own /etc/iptables/rules.v4, then Docker's FORWARD policy
iptables -A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT; iptables -A INPUT -p icmp -j ACCEPT
iptables -A INPUT -i lo -j ACCEPT; iptables -A INPUT -p udp --sport 123 -j ACCEPT
iptables -A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT
iptables -A INPUT -j REJECT --reject-with icmp-host-prohibited
iptables -A FORWARD -j REJECT --reject-with icmp-host-prohibited
iptables -P FORWARD DROP
# "internet" side: a veth to a namespace that plays the Mac's ISP link (192.0.2.0/24)
ip netns add mac; ip link add isp0 type veth peer name isp1; ip link set isp1 netns mac
ip addr add 192.0.2.1/24 dev isp0; ip link set isp0 up
ip -n mac addr add 192.0.2.2/24 dev isp1; ip -n mac link set isp1 up; ip -n mac link set lo up
# WireGuard: server wg0 here, client in the "mac" namespace with a full IPv4 tunnel
umask 077; wg genkey > s.key; wg genkey > c.key
ip link add wg0 type wireguard; ip addr add 10.66.0.1/24 dev wg0
wg set wg0 listen-port 51820 private-key s.key peer "$(wg pubkey < c.key)" allowed-ips 10.66.0.2/32
ip link set wg0 up
ip -n mac link add wg1 type wireguard
ip netns exec mac wg set wg1 private-key c.key peer "$(wg pubkey < s.key)" endpoint 192.0.2.1:51820 allowed-ips 0.0.0.0/0 persistent-keepalive 5
ip -n mac addr add 10.66.0.2/32 dev wg1; ip -n mac link set wg1 up
ip -n mac route add 10.66.0.0/24 dev wg1; ip -n mac route add 10.88.0.0/24 dev wg1; ip -n mac route add default dev wg1
/opt/cognisecure-cloud/gateway-firewall.sh up >/dev/null
/opt/cognisecure-cloud/lab-netns.sh up
ip netns exec cslab setpriv --reuid=nobody --regid=nogroup --clear-groups --no-new-privs python3 /opt/cognisecure-cloud/target.py --port 8080 > /tmp/target.log 2>&1 &
sleep 3
echo "host -> target:            $(curl -s -m 3 http://10.88.0.2:8080/health || echo FAIL)"
echo "mac (via wg) -> target:    $(ip netns exec mac curl -s -m 3 http://10.88.0.2:8080/health || echo FAIL)"
echo "target saw client:         $(tail -1 /tmp/target.log)"
echo "mac (via wg) -> internet:  $(ip netns exec mac curl -s -o /dev/null -w '%{http_code}' -m 8 https://www.wikipedia.org/ || echo FAIL)"
echo "handshake:                 $(wg show wg0 latest-handshakes | awk '{print ($2>0)?"yes":"no"}')"
nft list table inet cs_gateway | grep -E "vpn-|dropped" | sed 's/^\s*/  /'

echo VM-READY; exec sleep infinity
