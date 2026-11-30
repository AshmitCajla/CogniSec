#!/usr/bin/env bash
# Run the browser tests against the real product and its built console, with no network.
set -euo pipefail
cd "$(dirname "$0")/.."
docker info >/dev/null 2>&1 || { echo "BLOCKED: Docker is not running"; exit 3; }
PRODUCT="${PRODUCT:-cognisecure/ngfw:2.0.0-rc1}"
docker build -q -t cstest-frontend --build-arg PRODUCT="$PRODUCT" tests/frontend >/dev/null
out=(); [ -n "${SHOTS:-}" ] && { mkdir -p "$SHOTS"; chmod 777 "$SHOTS"; out=(-v "$(cd "$SHOTS" && pwd):/shots" -e SHOTS=/shots); }
exec docker run --rm --network none --shm-size 512m --tmpfs /tmp:uid=1000 -v "$PWD/tests:/app/tests:ro" -w /app \
  ${out[@]+"${out[@]}"} cstest-frontend python -m pytest -p no:cacheprovider -v -rs --tb=short "${@:-tests/frontend}"
