#!/usr/bin/env bash
# The private test target's network: namespace "cslab", veth cs-lab0 (10.88.0.1) <-> cs-lab1 (10.88.0.2).
#   lab-netns.sh up | down | status
# Idempotent. It creates only these two interfaces and this namespace; nothing else is changed.
set -euo pipefail
NS=cslab; HOST_IF=cs-lab0; NS_IF=cs-lab1
case "${1:-status}" in
  up)
    [ -e "/run/netns/$NS" ] || ip netns add "$NS"
    if ! ip link show "$HOST_IF" >/dev/null 2>&1; then
      ip link add "$HOST_IF" type veth peer name "$NS_IF"
      ip link set "$NS_IF" netns "$NS"
    fi
    ip addr replace 10.88.0.1/24 dev "$HOST_IF"
    ip link set "$HOST_IF" up
    ip -n "$NS" addr replace 10.88.0.2/24 dev "$NS_IF"
    ip -n "$NS" link set lo up
    ip -n "$NS" link set "$NS_IF" up
    ip -n "$NS" route replace default via 10.88.0.1
    ;;
  down)
    ip link del "$HOST_IF" 2>/dev/null || true
    ip netns del "$NS" 2>/dev/null || true
    ;;
  status)
    ip netns list | grep -w "$NS" && ip -n "$NS" -br addr && ip -br addr show "$HOST_IF"
    ;;
  *) echo "usage: $0 up|down|status" >&2; exit 2 ;;
esac
