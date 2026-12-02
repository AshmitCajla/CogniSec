#!/usr/bin/env bash
# Pre-deployment test of the cloud gateway design on a real Linux kernel, without a cloud VM.
#
#   scripts/cloud-gateway-selftest.sh [image]      (default cognisecure/ngfw:live-demo; build it first)
#
# A throwaway Ubuntu 24.04 container plays the VM, with Oracle's own iptables rules and Docker's
# FORWARD policy. It installs the real deploy/cloud firewall, lab namespace and target, and a REAL
# WireGuard tunnel to a namespace that plays the Mac. CogniSecure runs in the same network namespace
# (as with host networking on the VM), configured exactly as gateway-install.sh does it. Then the
# demonstration runs: normal traffic, scan, detection, approval request, approval, kernel drop,
# undo, recovery, audit. Everything is inside Docker's VM; this computer's network is not changed.
# It does NOT prove anything about a real cloud provider, a physical client, or the internet path.
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=${1:-cognisecure/ngfw:live-demo}
docker image inspect "$IMAGE" >/dev/null || { echo "build the image first: docker build -t $IMAGE ."; exit 3; }
TMP=$(mktemp -d); N=cs-selftest-$$
cleanup() { docker rm -f "$N-ngfw" "$N" >/dev/null 2>&1 || true; docker volume rm "$N-data" >/dev/null 2>&1 || true; rm -rf "$TMP"; }
trap cleanup EXIT
umask 077; python3 -c "import secrets;print(secrets.token_urlsafe(18)+'-Aa9')" > "$TMP/admin"
python3 -c "import secrets;print(secrets.token_urlsafe(18)+'-Bb7')" > "$TMP/analyst"
echo "== simulated VM (Ubuntu 24.04, WireGuard, lab, firewall)"
docker run -d --name "$N" --cap-add NET_ADMIN --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
  --sysctl net.ipv4.ip_forward=1 -v "$PWD/deploy/cloud:/src:ro" -w /root ubuntu:24.04 bash /src/selftest/vm-sim.sh >/dev/null
for _ in $(seq 100); do docker logs "$N" 2>&1 | grep -q VM-READY && break; sleep 3; done
docker logs "$N" 2>&1 | grep -E "^(host|mac|target|handshake)" || { docker logs "$N" | tail -20; exit 1; }
echo "== CogniSecure (gateway, nfqueue, supervised, AI enforcement off)"
NG=(docker run --network "container:$N" --user 0:0 --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges:true
    --read-only --tmpfs /tmp -v "$N-data:/var/lib/cognisecure")
"${NG[@]}" --rm -i "$IMAGE" python -m ngfw.cli setup --yes --docker --mode gateway --dataplane nfqueue --automation supervised \
  --mgmt 10.66.0.1/32 --confirm-enforcement --env /var/lib/cognisecure/cs.env --data /var/lib/cognisecure \
  --admin admin --password-stdin < "$TMP/admin" | grep -E "^READY"
"${NG[@]}" -d --name "$N-ngfw" "$IMAGE" python -m ngfw.cli run --env /var/lib/cognisecure/cs.env >/dev/null
for _ in $(seq 60); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$N-ngfw")" = healthy ] && break; sleep 3; done
[ "$(docker inspect -f '{{.State.Health.Status}}' "$N-ngfw")" = healthy ] || { docker logs --tail 40 "$N-ngfw"; exit 1; }
docker exec -i "$N-ngfw" python -m ngfw.cli create-user --env /var/lib/cognisecure/cs.env --role analyst --password-stdin \
  flow-analyst < "$TMP/analyst" | tail -1
echo "== demonstration sequence"
docker exec -i "$N" python3 /src/selftest/flow.py < "$TMP/analyst"
