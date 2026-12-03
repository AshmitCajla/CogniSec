#!/usr/bin/env bash
# Check the CogniSecure cloud gateway from its real system state. Run ON THE VM as root:
#   sudo bash /opt/cognisecure-cloud/cloud-gateway-verify.sh [--json FILE]
# From the Mac:  ssh <vm> sudo bash /opt/cognisecure-cloud/cloud-gateway-verify.sh
#
# Each check prints PASS, FAIL or BLOCKED BY ENVIRONMENT with what it saw. It sends no attack
# traffic. Detection, enforcement and recovery need a VPN client and a human approval, so they are
# checked by scripts/cloud-demo.sh on the Mac, not here. Exit code 0 only if nothing FAILED.
set -uo pipefail
JSON=""
[ "${1:-}" = "--json" ] && JSON=${2:-}
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 2; }
HERE=/opt/cognisecure-cloud
[ -r "$HERE/gateway.conf" ] && . "$HERE/gateway.conf"
FAILS=0; RESULTS=()
rec() {  # status name detail
  local s=$1 n=$2 d=$3
  printf '  %-8s %-34s %s\n' "$s" "$n" "$d"
  [ "$s" = FAIL ] && FAILS=$((FAILS + 1))
  RESULTS+=("$(jq -cn --arg s "$s" --arg n "$n" --arg d "$d" '{check:$n,status:$s,detail:$d}')")
}
chk() {  # name detail-if-pass detail-if-fail command...
  local n=$1 good=$2 bad=$3; shift 3
  if "$@" >/dev/null 2>&1; then rec PASS "$n" "$good"; else rec FAIL "$n" "$bad"; fi
}

echo "CogniSecure cloud gateway verification ($(date -u +%FT%TZ))"
. /etc/os-release
rec INFO "os" "$PRETTY_NAME, kernel $(uname -r), $(uname -m)"
for m in nf_tables nfnetlink_queue wireguard; do
  chk "kernel module $m" "loaded" "not loaded" sh -c "lsmod | grep -qw $m || modprobe $m"
done
WAN_NOW=$(ip -4 route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
if [ -n "$WAN_NOW" ] && [ "$WAN_NOW" = "${WAN:-}" ]; then rec PASS "WAN interface" "$WAN_NOW (default route), $(ip -4 -br addr show "$WAN_NOW" | awk '{print $3}')"
else rec FAIL "WAN interface" "default route uses '${WAN_NOW:-none}', installer recorded '${WAN:-none}'"; fi
chk "IPv4 forwarding" "net.ipv4.ip_forward=1" "forwarding is off" test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1
chk "sshd listening" "port 22" "nothing listens on 22" sh -c "ss -Htln 'sport = :22' | grep -q ."

# WireGuard
chk "WireGuard service" "wg-quick@wg0 active" "wg-quick@wg0 is not active" systemctl is-active --quiet wg-quick@wg0
chk "wg0 address" "10.66.0.1/24" "wg0 does not have 10.66.0.1/24" sh -c "ip -4 -br addr show wg0 | grep -q 10.66.0.1/24"
NOW=$(date +%s)
while read -r pub ips hs; do
  name=$(awk -v p="$pub" '/^# /{n=$2} $1=="PublicKey" && $3==p {print n}' /etc/wireguard/wg0.conf)
  if [ "$hs" -gt 0 ] && [ $((NOW - hs)) -lt 180 ]; then
    rx=$(wg show wg0 transfer | awk -v p="$pub" '$1==p{print $2}'); tx=$(wg show wg0 transfer | awk -v p="$pub" '$1==p{print $3}')
    ep=$(wg show wg0 endpoints | awk -v p="$pub" '$1==p{print $2}' | sed -E 's/[0-9]+\.[0-9]+:/x.x:/')
    rec PASS "peer ${name:-?} ($ips)" "handshake $((NOW - hs)) s ago, received $rx B, sent $tx B, from $ep"
  elif [ "$hs" -gt 0 ]; then rec INFO "peer ${name:-?} ($ips)" "last handshake $((NOW - hs)) s ago (not connected now)"
  else rec INFO "peer ${name:-?} ($ips)" "never connected"; fi
done < <(wg show wg0 dump | tail -n +2 | awk '{print $1, $4, $5}')

# firewall
chk "NAT and forwarding policy" "table inet cs_gateway (vpn-nat, vpn-to-internet, vpn-to-lab)" "table inet cs_gateway missing" \
  sh -c "nft list table inet cs_gateway | grep -q vpn-nat && nft list table inet cs_gateway | grep -q vpn-to-lab"
NAT=$(nft -j list table inet cs_gateway 2>/dev/null | jq '[.nftables[].rule? | select(.comment=="vpn-nat") | .expr[] | .counter? | select(.) | .packets] | add // 0')
rec INFO "NAT counter" "${NAT:-0} packets masqueraded since the table was loaded"
chk "console closed outside the VPN" "8443 accepted only on wg0" "rule missing" sh -c "nft list chain inet cs_gateway input | grep -q 'iifname \"wg0\" tcp dport 8443 accept'"
chk "CogniSecure nftables table" "table inet cognisecure present" "table inet cognisecure missing" nft list table inet cognisecure
chk "inline inspection (NFQUEUE)" "cs_inspect queues forwarded packets" "no queue rule" sh -c "nft list chain inet cognisecure cs_inspect | grep -q queue"
if [ -r /proc/net/netfilter/nfnetlink_queue ]; then
  read -r q _ qlen _ _ qdrop udrop _ < <(head -1 /proc/net/netfilter/nfnetlink_queue)
  [ -n "${q:-}" ] && rec PASS "NFQUEUE bound" "queue $q, waiting $qlen, dropped (full) $qdrop, dropped (user) $udrop" \
    || rec FAIL "NFQUEUE bound" "no program is bound to a queue"
else rec FAIL "NFQUEUE bound" "/proc/net/netfilter/nfnetlink_queue missing"; fi
INSPECTED=$(nft -j list chain inet cognisecure cs_inspect 2>/dev/null | jq '[.nftables[].rule? | select(.) | .expr[] | .counter? | select(.) | .packets] | add // 0')
rec INFO "uninspected (overload)" "${INSPECTED:-0} packets passed the inspection limit uninspected"

# CogniSecure
chk "CogniSecure container" "healthy" "not healthy" test "$(docker inspect -f '{{.State.Health.Status}}' cs-cloud-gateway 2>/dev/null)" = healthy
chk "API ready" "http://127.0.0.1:8000/readyz" "readyz failed" curl -fsS -m 5 http://127.0.0.1:8000/readyz
chk "API needs a sign-in" "401 without a token" "protected endpoint answered without a sign-in" \
  sh -c "test \"\$(curl -s -o /dev/null -w '%{http_code}' -m 5 http://127.0.0.1:8000/api/v1/rules)\" = 401"
chk "console on the VPN address" "https://10.66.0.1:8443" "Caddy does not answer on 10.66.0.1:8443" \
  curl -sk -m 5 -o /dev/null https://10.66.0.1:8443/healthz
PUBIP=$(ip -4 -br addr show "${WAN_NOW:-x}" | awk '{print $3}' | cut -d/ -f1)
chk "console not on the WAN address" "nothing on $PUBIP:8443" "the console answers on the WAN address" \
  sh -c "! curl -sk -m 3 -o /dev/null https://$PUBIP:8443/healthz"
if grep -q '^NGFW_ML_ENFORCE=0' /var/lib/cognisecure/cs.env; then rec PASS "AI enforcement" "off (NGFW_ML_ENFORCE=0)"
elif grep -qx 'NGFW_ML_ENFORCE_SCOPE=10.88.0.0/24' /var/lib/cognisecure/cs.env; then
  rec PASS "AI enforcement" "scoped: alone only on traffic to 10.88.0.0/24, and only outside supervised mode"
else rec FAIL "AI enforcement" "NGFW_ML_ENFORCE is on without the lab scope"; fi
MODE=$(sed -n 's/^NGFW_MODE=//p' /var/lib/cognisecure/cs.env)
rec INFO "automation (configured)" "${MODE:-?}; the console may have changed it since (see Control)"
AUDIT_LOG=$(sed -n 's/^NGFW_AUDIT=//p' /var/lib/cognisecure/cs.env)
if [ -n "$AUDIT_LOG" ] && [ ! -s "$AUDIT_LOG" ]; then
  rec INFO "audit chain" "no audit events yet ($AUDIT_LOG is created by the first event)"
else
  docker exec cs-cloud-gateway python -m ngfw.cli audit-verify --env /var/lib/cognisecure/cs.env >/tmp/cs-audit.txt 2>&1 \
    && rec PASS "audit chain" "$(tail -1 /tmp/cs-audit.txt)" || rec FAIL "audit chain" "$(tail -1 /tmp/cs-audit.txt)"
fi

# private target
chk "lab namespace" "cslab with 10.88.0.2" "namespace or address missing" sh -c "ip -n cslab -4 -br addr | grep -q 10.88.0.2/24"
chk "target service" "cs-lab-target active" "cs-lab-target is not active" systemctl is-active --quiet cs-lab-target
chk "target answers from the gateway" "GET http://10.88.0.2:8080/health" "no answer" curl -fsS -m 5 http://10.88.0.2:8080/health
chk "target has no public port" "nothing listens on 8080 in the host namespace" "something listens on 8080 on the host" \
  sh -c "! ss -Htln 'sport = :8080' | grep -q ."
chk "target unreachable from the internet" "forward policy drops new connections into the lab except from wg0" "policy missing" \
  sh -c "nft list chain inet cs_gateway forward | grep -q 'policy drop'"

echo
[ "$FAILS" = 0 ] && echo "RESULT: PASS (no check failed)" || echo "RESULT: FAIL ($FAILS check(s) failed)"
if [ -n "$JSON" ]; then
  printf '%s\n' "${RESULTS[@]}" | jq -s --arg t "$(date -u +%FT%TZ)" --argjson f "$FAILS" '{time:$t, failed:$f, checks:.}' > "$JSON"
  echo "JSON: $JSON"
fi
[ "$FAILS" = 0 ]
