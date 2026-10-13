#!/usr/bin/env bash
# Host-firewall mode: CogniSecure protects THIS machine. Taps the machine's own traffic,
# scores it, and drops attackers in the nftables `input` chain. No routing/gateway needed.
set -euo pipefail
mkdir -p /caps /app/artifacts/audit

echo "[firewall] starting CogniSecure (host mode — nftables input chain, autonomous)"
uvicorn ngfw.api.server:app --host 0.0.0.0 --port 8000 &
API_PID=$!

for _ in $(seq 1 90); do
  curl -sf http://localhost:8000/healthz >/dev/null 2>&1 && break
  sleep 1
done
echo "[firewall] API up. Protecting this host; dashboard on :8000"

IFACE="${CAP_IFACE:-any}"
echo "[firewall] tapping '${IFACE}' (rotate ${CAP_ROTATE:-5}s) -> pcap extractor -> /api/v1/flows"
# -Z root keeps tcpdump privileged so the -z post-rotate hook can write /caps and ship flows.
tcpdump -Z root -i "$IFACE" -n -s 0 -G "${CAP_ROTATE:-5}" -w '/caps/cap-%Y%m%d-%H%M%S.pcap' -z /usr/local/bin/ship.sh &

wait "$API_PID"
