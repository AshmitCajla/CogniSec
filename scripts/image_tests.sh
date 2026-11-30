#!/usr/bin/env bash
# Run tests on the product image's exact package versions, with no network and read-only source.
set -euo pipefail
cd "$(dirname "$0")/.."
docker info >/dev/null 2>&1 || { echo "BLOCKED: Docker is not running"; exit 3; }
PRODUCT="${PRODUCT:-cognisecure/ngfw:2.0.0-rc1}"
docker build -q -t cs-test-suite --build-arg PRODUCT="$PRODUCT" -f tests/Dockerfile tests >/dev/null
exec docker run --rm --network none --tmpfs /tmp:uid=1000 -v "$PWD:/repo:ro" -w /repo cs-test-suite \
  python -m pytest -q -rs -p no:cacheprovider "$@"
