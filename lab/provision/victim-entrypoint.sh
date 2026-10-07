#!/usr/bin/env bash
# Route back toward the attacker's segment via the sensor, start services, stay foreground.
set -eu
ip route replace 10.10.2.0/24 via 10.20.0.2
service ssh start
echo "[victim] sshd + nginx up on 10.20.0.10 (22, 80)"
exec nginx -g 'daemon off;'
