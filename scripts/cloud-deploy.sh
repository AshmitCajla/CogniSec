#!/usr/bin/env bash
# Deploy (or update) the CogniSecure cloud gateway from this Mac over SSH.
#
#   scripts/cloud-deploy.sh ubuntu@<public-ip> [-i ~/.ssh/key] [--ref <git ref>|--worktree] [--admin admin] [--rebuild]
#
#   --ref REF      the CogniSecure source to deploy (default HEAD). It must contain the "supervised"
#                  safety mode, so that blocks wait for a human.
#   --worktree     deploy this checkout as it is, including uncommitted files (for testing; the
#                  test report then says so).
#   --out DIR      save the Mac's WireGuard file there instead of ~/CogniSecure-cloud (the offline
#                  gateway uses ~/CogniSecure-local, so the Azure files are not touched).
#   --prebuilt TAG copy a local Docker image (built for the VM's architecture from the same source)
#                  instead of building on the VM. For small VMs (1 GB) that cannot build it.
#
# It copies deploy/cloud and the verify script to /opt/cognisecure-cloud, the source to
# /opt/cognisecure-src, runs gateway-install.sh with sudo, and fetches the Mac's WireGuard file to
# ~/CogniSecure-cloud/ (mode 700, outside the repository). On the first install it asks for the
# console administrator's password here and passes it over SSH on standard input. Nothing secret is
# printed or written into this repository.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="$HOME/CogniSecure-cloud" HOST="" KEY=() REF=HEAD WORKTREE=0 ADMIN=admin REBUILD="" PREBUILT=""
while [ $# -gt 0 ]; do
  case "$1" in
    -i) KEY=(-i "$2"); shift 2 ;;
    --ref) REF=$2; shift 2 ;;
    --worktree) WORKTREE=1; shift ;;
    --admin) ADMIN=$2; shift 2 ;;
    --rebuild) REBUILD=--rebuild; shift ;;
    --prebuilt) PREBUILT=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    -*) echo "unknown option $1" >&2; exit 2 ;;
    *) HOST=$1; shift ;;
  esac
done
[ -n "$HOST" ] || { sed -n 2,16p "$0"; exit 2; }
IP=${HOST#*@}
[[ "$IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "give the VM as user@<public IPv4>" >&2; exit 2; }
SSH=(ssh "${KEY[@]}" -o ConnectTimeout=15 -o ServerAliveInterval=20 "$HOST")
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

echo "== source"
if [ "$WORKTREE" = 1 ]; then
  git ls-files -co --exclude-standard -z | tar --no-xattrs --null -T - -czf "$TMP/src.tgz"
  echo "this checkout as it is: $(git rev-parse --short HEAD) plus uncommitted changes"
  grep -q '"supervised"' ngfw/soar/safety.py || { echo "this checkout has no supervised mode" >&2; exit 1; }
else
  git show "$REF:ngfw/soar/safety.py" 2>/dev/null | grep -q '"supervised"' \
    || { echo "$REF has no supervised safety mode, so blocks would not wait for a human. Commit it first, or use --worktree for a test." >&2; exit 1; }
  git archive --format=tar.gz -o "$TMP/src.tgz" "$REF"
  echo "commit $(git rev-parse --short "$REF")"
fi
tar --no-xattrs -czf "$TMP/cloud.tgz" -C deploy/cloud . -C ../../scripts cloud-gateway-verify.sh

echo "== connect"
"${SSH[@]}" 'echo "connected to $(hostname): $(. /etc/os-release; echo $PRETTY_NAME), $(uname -m)"; sudo -n true' \
  || { echo "SSH or passwordless sudo failed" >&2; exit 1; }

echo "== copy"
"${SSH[@]}" 'rm -rf /tmp/cs-deploy && mkdir -m 700 /tmp/cs-deploy && cat > /tmp/cs-deploy/src.tgz' < "$TMP/src.tgz"
"${SSH[@]}" 'cat > /tmp/cs-deploy/cloud.tgz' < "$TMP/cloud.tgz"
"${SSH[@]}" 'sudo sh -ec "install -d -m 755 /opt/cognisecure-cloud; rm -rf /opt/cognisecure-src.new; install -d -m 755 /opt/cognisecure-src.new
  tar -xzf /tmp/cs-deploy/cloud.tgz -C /opt/cognisecure-cloud --no-same-owner
  tar -xzf /tmp/cs-deploy/src.tgz -C /opt/cognisecure-src.new --no-same-owner
  rm -rf /opt/cognisecure-src; mv /opt/cognisecure-src.new /opt/cognisecure-src; rm -rf /tmp/cs-deploy"'
if [ -n "$PREBUILT" ]; then
  VM_ARCH=$("${SSH[@]}" 'dpkg --print-architecture')
  IMG_ARCH=$(docker image inspect -f '{{.Architecture}}' "$PREBUILT")
  [ "$VM_ARCH" = "$IMG_ARCH" ] || { echo "$PREBUILT is $IMG_ARCH but the VM is $VM_ARCH" >&2; exit 1; }
  echo "== copy image $PREBUILT ($IMG_ARCH, $(docker image inspect -f '{{.Size}}' "$PREBUILT" | awk '{printf "%d MB", $1/1048576}') before compression)"
  docker save "$PREBUILT" | gzip -1 | "${SSH[@]}" 'sudo sh -c "cat > /opt/cognisecure-cloud/image.tar.gz"'
  printf '%s\n' "$PREBUILT" | "${SSH[@]}" 'sudo sh -c "cat > /opt/cognisecure-cloud/image.ref"'
fi

echo "== install (this takes a while the first time)"
PW=""
if ! "${SSH[@]}" 'sudo test -f /var/lib/cognisecure/cs.env'; then
  echo "First install: choose the console password for '$ADMIN' (12+ characters, not shown)."
  read -r -s -p "Password: " PW; echo
  read -r -s -p "Again: " PW2; echo
  [ "$PW" = "$PW2" ] || { echo "the passwords did not match" >&2; exit 1; }
  unset PW2
fi
printf '%s\n' "$PW" | "${SSH[@]}" "sudo bash /opt/cognisecure-cloud/gateway-install.sh --public-ip $IP --admin $ADMIN $REBUILD"
unset PW

echo "== Mac WireGuard file"
install -d -m 700 "$OUT"
"${SSH[@]}" 'sudo cat /root/cognisecure-clients/mac.conf' > "$OUT/cognisecure-mac.conf"
chmod 600 "$OUT/cognisecure-mac.conf"
echo "saved $OUT/cognisecure-mac.conf (holds the Mac's private key; mode 600)"
echo
echo "Next: import it in the WireGuard app (docs/CLOUD_GATEWAY_RUNBOOK.md, step 3), then run:"
echo "  ssh ${KEY[*]} $HOST sudo bash /opt/cognisecure-cloud/cloud-gateway-verify.sh"
