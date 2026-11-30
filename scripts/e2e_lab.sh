#!/usr/bin/env bash
# Full user journey on the real product image: install, monitor, detect, block, review.
# Isolated in the same way as scripts/enforcement_lab.sh: no host networking and no internet.
set -euo pipefail
cd "$(dirname "$0")/.."
docker info >/dev/null 2>&1 || { echo "BLOCKED: Docker is not running"; exit 3; }
PRODUCT="${PRODUCT:-cstest-product:dev}"
[ -n "${SKIP_BUILD:-}" ] || docker build -q -t "$PRODUCT" . >/dev/null
docker build -q -t cstest-e2e --build-arg PRODUCT="$PRODUCT" tests/e2e >/dev/null
exec docker run --rm --name cstest-e2e-run --network none --tmpfs /tmp \
  --cap-add NET_ADMIN --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
  --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 \
  -v "$PWD/tests:/app/tests:ro" -w /app cstest-e2e \
  python -m pytest -p no:cacheprovider -v -rs --tb=short "${@:-tests/e2e}"
