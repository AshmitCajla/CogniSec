#!/usr/bin/env bash
# The cloud gateway demonstration, from this Mac while it is connected to the WireGuard VPN.
#   CS_CLOUD_HOST=ubuntu@<public-ip> scripts/cloud-demo.sh preflight|login|normal|attack|approve|
#                                                         verify-block|undo|verify-recovery|audit|all
# `attack` asks you to type "yes" and only ever targets the private lab address 10.88.0.2.
# See docs/CLOUD_GATEWAY_RUNBOOK.md.
exec python3 "$(dirname "$0")/cloud_demo.py" "$@"
