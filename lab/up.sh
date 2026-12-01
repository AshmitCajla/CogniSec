#!/usr/bin/env bash
# Build and start the isolated attack lab. Remove it afterwards with:
#   docker compose -f lab/docker-compose.lab.yml down -v
set -euo pipefail
cd "$(dirname "$0")/.."
compose() { docker compose -f lab/docker-compose.lab.yml "$@"; }

docker build -t cognisecure/ngfw:2.0.0-rc2 .
compose build
echo "Choose a password for the lab's admin account."
compose run --rm --no-deps sensor python -m ngfw.cli create-user admin \
  || echo "(continuing: the account may already exist)"
compose up -d
cat <<'EOF'

The lab is running.
  Console : http://localhost:8000 (sign in as admin)
  Attack  : docker compose -f lab/docker-compose.lab.yml exec attacker /opt/attack.sh
  Rules   : docker compose -f lab/docker-compose.lab.yml exec sensor nft list table inet cognisecure
  Remove  : docker compose -f lab/docker-compose.lab.yml down -v
EOF
