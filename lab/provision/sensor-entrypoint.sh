#!/usr/bin/env bash
# Sensor = gateway between devnet and servernet. Forwards traffic, starts the CogniSecure
# API (which, with NGFW_BACKEND=nftables + NGFW_EXECUTE=1, owns the real nft table), then
# taps the forwarded traffic and ships each capture slice to the tested pcap extractor.
set -euo pipefail

echo "[sensor] enabling IP forwarding"
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || echo 1 > /proc/sys/net/ipv4/ip_forward || true

mkdir -p /caps /app/artifacts/audit

echo "[sensor] starting CogniSecure API (nftables enforce / autonomous)"
uvicorn ngfw.api.server:app --host 0.0.0.0 --port 8000 &
API_PID=$!

echo "[sensor] waiting for API health"
for _ in $(seq 1 90); do
  curl -sf http://localhost:8000/healthz >/dev/null 2>&1 && break
  sleep 1
done
echo "[sensor] API up — nft base table:"
nft list table inet cognisecure 2>/dev/null || echo "  (table appears once the first rule is enforced)"

IFACE="${CAP_IFACE:-any}"
echo "[sensor] tapping '${IFACE}' forwarded traffic (rotate ${CAP_ROTATE:-5}s) -> pcap extractor -> /api/v1/flows"
# -z runs ship.sh on each closed slice with the pcap path as $1; -s 0 keeps full headers.
# -Z root keeps tcpdump as root so the post-rotate hook can write /caps and ship flows (tcpdump
# otherwise drops to the unprivileged 'tcpdump' user and the hook fails with EACCES).
# CAP_FILTER is an optional BPF expression — on a gateway, scope the tap to ingress toward the
# protected segment so only traffic crossing into it is inspected (and host/orchestrator noise
# is excluded), exactly as an inline firewall protecting a server zone would.
echo "[sensor] capture filter: '${CAP_FILTER:-<none>}'"
tcpdump -Z root -i "$IFACE" -n -s 0 -G "${CAP_ROTATE:-5}" -w '/caps/cap-%Y%m%d-%H%M%S.pcap' -z /usr/local/bin/ship.sh ${CAP_FILTER:+$CAP_FILTER} &

wait "$API_PID"
