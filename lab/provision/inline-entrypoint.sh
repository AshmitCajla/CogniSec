#!/usr/bin/env bash
# Inline data-plane entrypoint: runs the API (dashboard + ML scoring of completed flows) and the
# NFQUEUE packet-path process together. The kernel hands unclassified packets to the inline
# engine for an immediate verdict; rules it (and the ML path) install are enforced at line rate.
set -euo pipefail
MODE="${NGFW_FW_MODE:-forward}"
mkdir -p /app/artifacts/audit

if [ "$MODE" = "forward" ]; then
  echo "[inline] enabling IP forwarding (gateway mode)"
  sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || echo 1 > /proc/sys/net/ipv4/ip_forward || true
fi

echo "[inline] starting CogniSecure API"
uvicorn ngfw.api.server:app --host 0.0.0.0 --port 8000 &
API_PID=$!
for _ in $(seq 1 90); do curl -sf http://localhost:8000/healthz >/dev/null 2>&1 && break; sleep 1; done
echo "[inline] API up"

# completed flows from the packet path are POSTed here for full ML scoring
export NGFW_INLINE_ML_POST="${NGFW_INLINE_ML_POST:-http://localhost:8000/api/v1/flows}"
echo "[inline] binding NFQUEUE ${NGFW_NFQUEUE:-0} (mode=$MODE); ML scoring -> $NGFW_INLINE_ML_POST"
python -m ngfw.dataplane.nfqueue --queue "${NGFW_NFQUEUE:-0}" --mode "$MODE" &
NFQ_PID=$!

# if either half dies, stop the container so the orchestrator restarts it (fail-safe: nft rule
# uses `bypass`, so while nfqueue is down the box still forwards instead of black-holing)
wait -n "$API_PID" "$NFQ_PID"
echo "[inline] a component exited; shutting down"
kill "$API_PID" "$NFQ_PID" 2>/dev/null || true
