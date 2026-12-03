#!/usr/bin/env bash
# Install the CogniSecure cloud gateway on an Ubuntu 22.04/24.04 VM. Run as root. Idempotent: run it
# again to repair or update. Normally started from the Mac by scripts/cloud-deploy.sh.
#
#   sudo bash /opt/cognisecure-cloud/gateway-install.sh --public-ip 203.0.113.7 [--admin admin] [--rebuild]
#
# If CogniSecure has not been configured yet, the first line of standard input is the
# administrator's password. It is passed to `ngfw.cli setup` on standard input, never stored here.
#
# What it changes on the VM (and nothing else; see docs/CLOUD_GATEWAY_ROLLBACK.md to undo it):
#   packages     wireguard-tools nftables docker.io docker-compose-v2 conntrack tcpdump qrencode jq
#   sysctl       /etc/sysctl.d/90-cognisecure-gateway.conf   net.ipv4.ip_forward=1
#   WireGuard    /etc/wireguard/wg0.conf (10.66.0.1/24, udp 51820), peers mac 10.66.0.2, phone 10.66.0.3
#   clients      /root/cognisecure-clients/{mac,phone}.conf  (mode 600, hold private keys)
#   lab          namespace cslab, veth cs-lab0 10.88.0.1 <-> 10.88.0.2, target on :8080 (systemd)
#   firewall     nftables table inet cs_gateway + iptables ACCEPT rules commented "cs-gateway"
#   CogniSecure  image cognisecure/ngfw:cloud, data in /var/lib/cognisecure, Compose project cscloud
# It never flushes the ruleset, never changes sshd, routes or DNS of the VM itself.
set -euo pipefail
umask 077
HERE=/opt/cognisecure-cloud
SRC=/opt/cognisecure-src
PUBLIC_IP="" ADMIN=admin REBUILD=0 WGPORT=51820
while [ $# -gt 0 ]; do
  case "$1" in
    --public-ip) PUBLIC_IP=$2; shift 2 ;;
    --admin) ADMIN=$2; shift 2 ;;
    --rebuild) REBUILD=1; shift ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
step() { printf '\n== %s\n' "$*"; }
die() { echo "FAILED: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root (sudo)"
[[ "$PUBLIC_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "--public-ip must be the VM's public IPv4 address"
[ -d "$HERE" ] && [ -f "$SRC/Dockerfile" ] || die "copy deploy/cloud to $HERE and the source to $SRC first (cloud-deploy.sh does)"
ADMIN_PW=""
if [ ! -f /var/lib/cognisecure/cs.env ]; then
  IFS= read -r ADMIN_PW || die "first install: the administrator's password must be the first line of standard input"
  [ ${#ADMIN_PW} -ge 12 ] || die "the administrator's password must have at least 12 characters"
fi
exec 0</dev/null          # nothing below may read the password by accident

step "system"
. /etc/os-release
echo "OS: $PRETTY_NAME  kernel: $(uname -r)  arch: $(uname -m)"
case "$VERSION_ID" in 22.04|24.04) ;; *) die "tested only on Ubuntu 22.04 and 24.04 (this is $VERSION_ID)" ;; esac
WAN=$(ip -4 route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[ -n "$WAN" ] || die "no IPv4 default route, so no WAN interface"
echo "WAN interface (from the default route): $WAN  address: $(ip -4 -br addr show "$WAN" | awk '{print $3}')"
SSH_BEFORE=$(ss -Htln 'sport = :22' | wc -l)
[ "$SSH_BEFORE" -gt 0 ] || echo "note: nothing listens on port 22 (SSH may use another port)"

step "packages and safe updates"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get -y -q -o Dpkg::Options::=--force-confold upgrade
apt-get -y -q install wireguard-tools nftables docker.io docker-compose-v2 conntrack tcpdump qrencode jq python3 curl
systemctl enable --now docker >/dev/null
for m in nfnetlink_queue wireguard; do modprobe "$m" || die "kernel module $m is missing"; done
nft --version

step "memory"
MEM_MB=$(awk '/^MemTotal/ {print int($2/1024)}' /proc/meminfo)
SWAP_MB=$(awk '/^SwapTotal/ {print int($2/1024)}' /proc/meminfo)
echo "memory ${MEM_MB} MB, swap ${SWAP_MB} MB"
if [ "$MEM_MB" -lt 3000 ] && [ "$SWAP_MB" -lt 1000 ]; then
  # Small VMs (for example 1 GB): add a 2 GB swap file so Docker and CogniSecure fit.
  if [ ! -f /swapfile-cognisecure ]; then
    fallocate -l 2G /swapfile-cognisecure && chmod 600 /swapfile-cognisecure && mkswap -q /swapfile-cognisecure
  fi
  swapon /swapfile-cognisecure 2>/dev/null || true
  grep -q '^/swapfile-cognisecure ' /etc/fstab || echo '/swapfile-cognisecure none swap sw 0 0' >> /etc/fstab
  echo "added swap: $(awk '/^SwapTotal/ {print int($2/1024)}' /proc/meminfo) MB"
fi

step "IPv4 forwarding"
printf 'net.ipv4.ip_forward = 1\n' > /etc/sysctl.d/90-cognisecure-gateway.conf
chmod 644 /etc/sysctl.d/90-cognisecure-gateway.conf
sysctl -q -p /etc/sysctl.d/90-cognisecure-gateway.conf
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] || die "IPv4 forwarding is still off"
echo "net.ipv4.ip_forward = 1"

step "WireGuard"
install -d -m 700 /etc/wireguard /etc/wireguard/clients /root/cognisecure-clients
key() { [ -s "$1" ] || wg genkey > "$1"; chmod 600 "$1"; }
key /etc/wireguard/server.key
SERVER_PUB=$(wg pubkey < /etc/wireguard/server.key)
declare -A ADDR=([mac]=10.66.0.2 [phone]=10.66.0.3)
PEERS=""
for c in mac phone; do
  key "/etc/wireguard/clients/$c.key"
  [ -s "/etc/wireguard/clients/$c.psk" ] || wg genpsk > "/etc/wireguard/clients/$c.psk"
  chmod 600 "/etc/wireguard/clients/$c.psk"
  PUB=$(wg pubkey < "/etc/wireguard/clients/$c.key")
  PEERS+="
[Peer]
# $c
PublicKey = $PUB
PresharedKey = $(cat "/etc/wireguard/clients/$c.psk")
AllowedIPs = ${ADDR[$c]}/32
"
  cat > "/root/cognisecure-clients/$c.conf" <<EOF
# CogniSecure cloud gateway: $c (${ADDR[$c]}). Full IPv4 tunnel. Holds a private key: keep it private.
[Interface]
PrivateKey = $(cat "/etc/wireguard/clients/$c.key")
Address = ${ADDR[$c]}/32
DNS = 1.1.1.1, 9.9.9.9
MTU = 1280

[Peer]
PublicKey = $SERVER_PUB
PresharedKey = $(cat "/etc/wireguard/clients/$c.psk")
Endpoint = $PUBLIC_IP:$WGPORT
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF
  chmod 600 "/root/cognisecure-clients/$c.conf"
done
# peers added later with add-peer.sh (for example a second machine for live attacks) are kept
for f in /etc/wireguard/peers.d/*.conf; do [ -f "$f" ] && PEERS+="
$(cat "$f")
"; done
NEW=$(mktemp)
cat > "$NEW" <<EOF
# CogniSecure cloud gateway. NAT and forwarding policy: /opt/cognisecure-cloud/gateway-firewall.sh
[Interface]
Address = 10.66.0.1/24
ListenPort = $WGPORT
MTU = 1280
PrivateKey = $(cat /etc/wireguard/server.key)
$PEERS
EOF
if ! cmp -s "$NEW" /etc/wireguard/wg0.conf; then
  install -m 600 "$NEW" /etc/wireguard/wg0.conf
  systemctl enable wg-quick@wg0 >/dev/null
  systemctl restart wg-quick@wg0
else
  systemctl enable --now wg-quick@wg0 >/dev/null
fi
rm -f "$NEW"
wg show wg0 | sed -E 's/(preshared key|private key): .*/\1: (hidden)/'

step "private lab target (namespace cslab, 10.88.0.2:8080)"
chmod 755 "$HERE" "$HERE"/*.sh
chmod 644 "$HERE"/*.py "$HERE"/*.service "$HERE"/Caddyfile "$HERE"/docker-compose.cloud.yml
printf 'WAN=%s\nWGPORT=%s\n' "$WAN" "$WGPORT" > "$HERE/gateway.conf"
chmod 644 "$HERE/gateway.conf"
for u in cs-lab-netns cs-lab-target cs-gateway-firewall; do
  install -m 644 "$HERE/$u.service" "/etc/systemd/system/$u.service"
done
systemctl daemon-reload
systemctl enable --now cs-lab-netns cs-lab-target >/dev/null
systemctl restart cs-lab-target

step "NAT and forwarding policy"
systemctl enable cs-gateway-firewall >/dev/null
"$HERE/gateway-firewall.sh" up
systemctl start cs-gateway-firewall

step "CogniSecure image"
if [ -f "$HERE/image.tar.gz" ] && [ -f "$HERE/image.ref" ]; then
  # Built on the Mac by cloud-deploy.sh --prebuilt (for small VMs that cannot build it).
  REF=$(head -n1 "$HERE/image.ref")
  echo "loading the image built on the Mac ($REF)"
  gunzip -c "$HERE/image.tar.gz" | docker load -q
  docker tag "$REF" cognisecure/ngfw:cloud
  rm -f "$HERE/image.tar.gz"
elif [ "$REBUILD" = 1 ] || ! docker image inspect cognisecure/ngfw:cloud >/dev/null 2>&1; then
  echo "building from $SRC (about 10-20 minutes on 2 cores)"
  docker build -q -t cognisecure/ngfw:cloud "$SRC"
fi
[ "$(docker image inspect -f '{{.Architecture}}' cognisecure/ngfw:cloud)" = "$(dpkg --print-architecture)" ] \
  || die "the CogniSecure image is not built for $(dpkg --print-architecture)"
docker image inspect caddy:2.8-alpine >/dev/null 2>&1 || docker pull -q caddy:2.8-alpine
install -d -m 700 /var/lib/cognisecure /var/lib/cognisecure-caddy
COMPOSE=(docker compose -f "$HERE/docker-compose.cloud.yml")

step "CogniSecure configuration"
if [ ! -f /var/lib/cognisecure/cs.env ]; then
  printf '%s\n' "$ADMIN_PW" | "${COMPOSE[@]}" run --rm -T cognisecure python -m ngfw.cli setup --yes --docker \
    --mode gateway --dataplane nfqueue --automation supervised --mgmt 10.66.0.1/32 --confirm-enforcement \
    --env /var/lib/cognisecure/cs.env --data /var/lib/cognisecure --admin "$ADMIN" --password-stdin \
    | grep -v -i -E 'secret|key|token|password'
  unset ADMIN_PW
  [ -f /var/lib/cognisecure/cs.env ] || die "setup did not create the configuration"
else
  echo "existing configuration kept (/var/lib/cognisecure/cs.env)"
fi
# AI blocking stays off, or is limited to the private lab (NGFW_ML_ENFORCE_SCOPE=10.88.0.0/24), never wider
grep -q '^NGFW_ML_ENFORCE=0' /var/lib/cognisecure/cs.env \
  || grep -qx 'NGFW_ML_ENFORCE_SCOPE=10.88.0.0/24' /var/lib/cognisecure/cs.env \
  || die "NGFW_ML_ENFORCE must be 0, or limited with NGFW_ML_ENFORCE_SCOPE=10.88.0.0/24"
grep -q '^NGFW_MODE=supervised' /var/lib/cognisecure/cs.env || echo "note: automation mode is not supervised; blocks may not wait for approval"

step "start"
"${COMPOSE[@]}" up -d
for i in $(seq 1 90); do
  [ "$(docker inspect -f '{{.State.Health.Status}}' cs-cloud-gateway 2>/dev/null)" = healthy ] && break
  sleep 2
done
[ "$(docker inspect -f '{{.State.Health.Status}}' cs-cloud-gateway)" = healthy ] || { docker logs --tail 80 cs-cloud-gateway; die "CogniSecure did not become healthy"; }
echo "CogniSecure is healthy; console: https://10.66.0.1:8443 (VPN only)"

step "SSH is still reachable"
[ "$(ss -Htln 'sport = :22' | wc -l)" -ge "$SSH_BEFORE" ] || die "sshd is no longer listening"
echo "sshd listening; nothing on input is blocked by CogniSecure in forward mode"

step "done"
echo "Verify:  sudo bash $HERE/cloud-gateway-verify.sh"
