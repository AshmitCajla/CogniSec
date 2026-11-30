#!/usr/bin/env bash
# Run the firewall enforcement tests against a real Linux kernel with real packets.
#
# Safe for the host: --network none gives the container its own empty network namespace, the
# repository is mounted read-only, and host networking is never used. SYS_ADMIN is needed only to
# create the attacker and server namespaces inside the container.
set -euo pipefail
cd "$(dirname "$0")/.."
docker info >/dev/null 2>&1 || { echo "BLOCKED: Docker is not running"; exit 3; }
docker build -q -t cstest-kernel tests/enforcement >/dev/null
exec docker run --rm --name cstest-kernel-run --network none \
  --cap-add NET_ADMIN --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
  --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 \
  -v "$PWD:/repo:ro" cstest-kernel "$@"
