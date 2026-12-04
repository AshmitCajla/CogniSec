#!/usr/bin/env bash
# CogniSecure team demonstration: one command, run on the Mac with the WireGuard tunnel active.
#
#   scripts/team-demo.sh            the whole sequence (asks you to type "yes" before the scan, and
#                                   waits for you to approve the block in the console)
#   scripts/team-demo.sh login      sign in again (password and authenticator code, typed by you)
#   scripts/team-demo.sh --from STEP  continue after a stop (wait-approval, verify-block, undo, ai-attack, audit)
#   scripts/team-demo.sh --approve-here  approve from this terminal (signed-in admin) instead of the console
#   scripts/team-demo.sh --yes          do not ask before the two bounded test scans
#
# Sequence: preflight (VPN route, egress, target, handshake) -> gateway health -> normal traffic ->
# bounded scan of the private lab target -> detection and approval request -> YOU approve in the console
# -> kernel rule, counter, packet capture, target log, console still reachable -> undo -> recovery ->
# audit chain. Evidence goes to ~/CogniSecure-cloud/results/ (outside the repository).
#
# Settings come from ~/CogniSecure-cloud/demo.env (CS_CLOUD_HOST, CS_CLOUD_KEY), never from the repo.
# Offline gateway on this Mac (docs/demo/OFFLINE_DEMO_RUNBOOK.md): CS_DEMO_ENV=~/CogniSecure-local/demo.env scripts/team-demo.sh
set -euo pipefail
cd "$(dirname "$0")/.."
# CS_DEMO_ENV picks another gateway's settings, e.g. the offline one: CS_DEMO_ENV=~/CogniSecure-local/demo.env
ENVF="${CS_DEMO_ENV:-$HOME/CogniSecure-cloud/demo.env}"
[ -r "$ENVF" ] && . "$ENVF"
: "${CS_CLOUD_HOST:?set CS_CLOUD_HOST in $ENVF (user@<gateway public IPv4>)}"
export CS_CLOUD_HOST CS_CLOUD_KEY="${CS_CLOUD_KEY:-}" CS_DEMO_HOME="${CS_DEMO_HOME:-$HOME/CogniSecure-cloud}" CS_TUNNEL="${CS_TUNNEL:-full}"

# Hard stops before anything is sent: the only test destination is the private lab target.
grep -q '^TARGET, PORT, MAC_IP, PHONE_IP = "10.88.0.2", 8080, "10.66.0.2", "10.66.0.3"$' scripts/cloud_demo.py \
  || { echo "STOP: the demo target is not the isolated lab target 10.88.0.2:8080" >&2; exit 2; }
[ "$(python3 deploy/cloud/trafficgen.py probe --dst 8.8.8.8 >/dev/null 2>&1; echo $?)" = 2 ] \
  || { echo "STOP: the traffic generator's public-address refusal is not working" >&2; exit 2; }
# Management must not depend on the tunnel: SSH to the gateway has to work with or without it.
ssh ${CS_CLOUD_KEY:+-i "$CS_CLOUD_KEY"} -o BatchMode=yes -o ConnectTimeout=10 "$CS_CLOUD_HOST" true \
  || { echo "STOP: no SSH to the gateway, so it could not be checked or recovered" >&2; exit 2; }

if [ "${1:-}" = login ] || ! python3 - <<'PY'
import json, os, sys, time
try:
    s = json.load(open(os.path.join(os.environ["CS_DEMO_HOME"], "session.json")))
    import base64
    exp = json.loads(base64.urlsafe_b64decode(s["token"].split(".")[1] + "==")).get("exp", 0)
    sys.exit(0 if exp - time.time() > 900 else 1)
except Exception:
    sys.exit(1)
PY
then
  echo "Sign in to the console (password and authenticator code; nothing is saved but the session):"
  python3 scripts/cloud_demo.py login
  [ "${1:-}" = login ] && exit 0
fi
# After a stop (for example a dropped link), continue from a step: scripts/team-demo.sh --from wait-approval
exec python3 scripts/cloud_demo.py team "$@"
