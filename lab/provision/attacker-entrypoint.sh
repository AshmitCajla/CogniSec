#!/usr/bin/env bash
# Route all traffic for the victim's segment through the sensor/gateway, then idle.
set -eu
ip route replace 10.20.0.0/24 via 10.10.2.2
echo "[attacker] route to servers via sensor set. Run: /opt/attack.sh"
exec sleep infinity
