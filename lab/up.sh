#!/usr/bin/env bash
# One-command lab bring-up.
#   1. build the base CogniSecure image WITHOUT build-time training (uses the bundled model)
#   2. build + start attacker / victim / sensor
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== [1/2] building base image (cognisecure/ngfw:latest, bundled model) =="
docker build -t cognisecure/ngfw:latest --build-arg TRAIN_AT_BUILD=0 .

echo "== [2/2] building + starting the lab =="
docker compose -f lab/docker-compose.lab.yml up --build -d

cat <<'EOF'

Lab is up.
  Dashboard / API : http://localhost:8000   (live detections, rules, audit)
  Launch attack   : docker compose -f lab/docker-compose.lab.yml exec attacker /opt/attack.sh
  Watch rules      : watch -n1 'curl -s localhost:8000/api/v1/rules | python3 -m json.tool'
  Sensor nft table : docker compose -f lab/docker-compose.lab.yml exec sensor nft list table inet cognisecure
  Tear down        : docker compose -f lab/docker-compose.lab.yml down
EOF
