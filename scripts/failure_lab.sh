#!/usr/bin/env bash
# Cause real failures: a full filesystem, and a Redis server that is stopped and killed.
# No network. The repository is read-only, and the small disk exists only in this container.
set -euo pipefail
cd "$(dirname "$0")/.."
docker info >/dev/null 2>&1 || { echo "BLOCKED: Docker is not running"; exit 3; }
PRODUCT="${PRODUCT:-cognisecure/ngfw:2.0.0-rc2}"
docker build -q -t cstest-failure --build-arg PRODUCT="$PRODUCT" tests/failure >/dev/null
exec docker run --rm --network none --tmpfs /tmp:uid=1000 --tmpfs /small:size=2m,uid=1000 \
  -v "$PWD:/repo:ro" -w /repo cstest-failure python -m pytest -p no:cacheprovider -q -rs "${@:-tests/failure}"
