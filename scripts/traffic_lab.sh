#!/usr/bin/env bash
# Generate labelled lab traffic. Usage: traffic_lab.sh OUT_DIR session split seed seconds attacks
# The container has no network. All traffic, including attacks, stays in its private namespaces.
set -euo pipefail
cd "$(dirname "$0")/.."
docker info >/dev/null 2>&1 || { echo "BLOCKED: Docker is not running"; exit 3; }
out=$1; shift
mkdir -p "$out"; out=$(cd "$out" && pwd)
image=${TRAFFIC_IMAGE:-cstest-traffic}
docker image inspect "$image" >/dev/null 2>&1 || docker build -q -t "$image" lab/traffic >/dev/null
exec docker run --rm --network none --tmpfs /tmp --cap-add NET_ADMIN --cap-add SYS_ADMIN \
  --security-opt apparmor=unconfined --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 \
  -v "$out:/out" "$image" "$@"
