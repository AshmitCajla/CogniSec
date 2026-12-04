#!/usr/bin/env bash
# The offline CogniSecure gateway: an Ubuntu 24.04 VM on this Mac (Multipass), so the team demo does not
# need the internet. Same installer as the Azure gateway (deploy/cloud/gateway-install.sh, through
# scripts/cloud-deploy.sh); only the host changes. See docs/demo/OFFLINE_DEMO_RUNBOOK.md.
#
#   scripts/offline-gateway.sh create     make the VM (arm64 Ubuntu 24.04, 4 CPUs, 6 GB, 30 GB); needs internet once
#   scripts/offline-gateway.sh deploy     install or update CogniSecure on it (asks for the console password
#                                         on the first install), write ~/CogniSecure-local/demo.env and the
#                                         lab-only WireGuard file ~/CogniSecure-local/cs-local.conf
#   scripts/offline-gateway.sh ai-scope   allow the AI to block alone, only traffic to 10.88.0.0/24 (as on Azure)
#   scripts/offline-gateway.sh tunnel-up|tunnel-down   the lab-only tunnel, with wg-quick (asks for your Mac password).
#                                         Not the WireGuard app: it binds its socket to Wi-Fi (en0), so it cannot
#                                         reach the VM on the Mac's own bridge ("sendto: no route to host").
#   scripts/offline-gateway.sh start|stop|status|ip|ssh|verify
#
# Everything private (SSH key, console session, WireGuard file with its private key) stays in
# ~/CogniSecure-local (mode 700), never in this repository. ~/CogniSecure-cloud (the Azure gateway) is not touched.
set -euo pipefail
cd "$(dirname "$0")/.."
VM=cs-offline
DIR="$HOME/CogniSecure-local"
KEY="$DIR/vm_key"
export PATH="/usr/local/bin:/opt/homebrew/bin:$PATH"
command -v multipass >/dev/null || { echo "Multipass is not installed: brew install --cask multipass" >&2; exit 1; }

vm_ip() {
  multipass info "$VM" --format json 2>/dev/null | python3 -c '
import json, sys
d = json.load(sys.stdin)["info"]["'"$VM"'"]
ips = [i for i in d.get("ipv4", []) if not i.startswith(("10.66.", "10.88.", "172.17."))]
print(ips[0] if ips else "")'
}
ssh_vm() { ssh -i "$KEY" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "ubuntu@$(vm_ip)" "$@"; }

case "${1:-status}" in
  create)
    install -d -m 700 "$DIR"
    [ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C cognisecure-local -f "$KEY"
    printf '#cloud-config\nssh_authorized_keys:\n  - %s\n' "$(cat "$KEY.pub")" > "$DIR/cloud-init.yaml"
    # A slow network can make Multipass give up on its own download ("Hash ... does not match"); then
    # download the image with curl (resumable) to $DIR/noble-arm64.img and it is used from there.
    IMG=24.04; [ -f "$DIR/noble-arm64.img" ] && IMG="file://$DIR/noble-arm64.img"
    multipass launch "$IMG" --name "$VM" --cpus 4 --memory 6G --disk 30G --cloud-init "$DIR/cloud-init.yaml" --timeout 900
    echo "VM $VM at $(vm_ip)"
    ;;
  deploy)
    IP=$(vm_ip); [ -n "$IP" ] || { echo "VM $VM is not running: scripts/offline-gateway.sh start" >&2; exit 1; }
    # a re-created VM can get the same address with a new host key: forget only that address's old key
    ssh -i "$KEY" -o BatchMode=yes -o ConnectTimeout=10 "ubuntu@$IP" true 2>/dev/null \
      || { ssh-keygen -R "$IP" >/dev/null 2>&1 || true; ssh_vm true; }
    scripts/cloud-deploy.sh "ubuntu@$IP" -i "$KEY" --out "$DIR" "${@:2}"
    mv "$DIR/cognisecure-mac.conf" "$DIR/cognisecure-mac-full.conf"
    python3 scripts/cloud-client-conf.py "$DIR/cognisecure-mac-full.conf" --lab-only -o "$DIR/cs-local.conf"
    rm -f "$DIR/cognisecure-mac-full.conf" "$DIR/console-root.crt" "$DIR/session.json" "$DIR/demo-state.json"
    umask 077
    cat > "$DIR/demo.env" <<EOF
# Offline gateway (Multipass VM on this Mac). Use: CS_DEMO_ENV=$DIR/demo.env scripts/team-demo.sh
CS_CLOUD_HOST=ubuntu@$IP
CS_CLOUD_KEY=$KEY
CS_DEMO_HOME=$DIR
CS_TUNNEL=lab-only
EOF
    echo "wrote $DIR/demo.env and $DIR/cs-local.conf (lab-only WireGuard file; import it in the WireGuard app)"
    ;;
  ai-scope)
    ssh_vm 'sudo sh -ec "
      f=/var/lib/cognisecure/cs.env
      sed -i -e /^NGFW_ML_ENFORCE=/d -e /^NGFW_ML_ENFORCE_SCOPE=/d \$f
      printf \"NGFW_ML_ENFORCE=1\nNGFW_ML_ENFORCE_SCOPE=10.88.0.0/24\n\" >> \$f
      docker compose -f /opt/cognisecure-cloud/docker-compose.cloud.yml up -d --force-recreate cognisecure >/dev/null
      for i in \$(seq 90); do [ \$(docker inspect -f {{.State.Health.Status}} cs-cloud-gateway) = healthy ] && break; sleep 2; done
      grep ^NGFW_ML_ENFORCE \$f; docker inspect -f {{.State.Health.Status}} cs-cloud-gateway"'
    ;;
  tunnel-up)
    command -v wg-quick >/dev/null || { echo "needs wireguard-tools: brew install wireguard-tools" >&2; exit 1; }
    scutil --nc list | grep -q '(Connected).*"cs-' && { echo "deactivate the tunnel in the WireGuard app first (cs-local or cs-gw2)" >&2; exit 1; }
    sudo "$(command -v wg-quick)" up "$DIR/cs-local.conf"
    for i in 1 2 3 4 5; do ping -c1 -t2 10.66.0.1 >/dev/null 2>&1 && { echo "tunnel up: gateway 10.66.0.1 answers"; exit 0; }; done
    echo "tunnel is up but 10.66.0.1 does not answer: is the VM running (scripts/offline-gateway.sh status)?" >&2; exit 1
    ;;
  tunnel-down) sudo "$(command -v wg-quick)" down "$DIR/cs-local.conf" ;;
  start) multipass start "$VM"; echo "VM $VM at $(vm_ip)" ;;
  stop) multipass stop "$VM" ;;
  ip) vm_ip ;;
  ssh) shift; ssh_vm "$@" ;;
  verify) ssh_vm sudo bash /opt/cognisecure-cloud/cloud-gateway-verify.sh ;;
  status) multipass info "$VM" 2>&1 | sed -n '1,12p' ;;
  *) sed -n 2,17p "$0"; exit 2 ;;
esac
