#!/usr/bin/env bash
# Puts the team demonstration back to its starting state. It touches only what the demo created:
# the block of this Mac's VPN address (10.66.0.2) made by the demo's approval, and the demo's local
# state file. It never flushes rules, removes peers, or touches other blocks, approvals or user data.
set -euo pipefail
cd "$(dirname "$0")/.."
# CS_DEMO_ENV picks another gateway's settings, e.g. the offline one: CS_DEMO_ENV=~/CogniSecure-local/demo.env
ENVF="${CS_DEMO_ENV:-$HOME/CogniSecure-cloud/demo.env}"
[ -r "$ENVF" ] && . "$ENVF"
: "${CS_CLOUD_HOST:?set CS_CLOUD_HOST in $ENVF}"
export CS_CLOUD_HOST CS_CLOUD_KEY="${CS_CLOUD_KEY:-}" CS_DEMO_HOME="${CS_DEMO_HOME:-$HOME/CogniSecure-cloud}" CS_TUNNEL="${CS_TUNNEL:-full}"
python3 - <<'PY'
import json, os, sys
sys.path.insert(0, "scripts")
import cloud_demo as d
vm = d.VM(os.environ["CS_CLOUD_HOST"], os.environ.get("CS_CLOUD_KEY") or None)
st = d.state()
aid = st.get("approval")
if aid and d.mac_rules(vm):
    try:
        code, out = d.Session(vm).post(f"/soar/rollback/{aid}")
        print(f"undo of the demo's approval {aid}: {code} {out.get('status') if isinstance(out, dict) else out}")
    except d.Failed as e:
        print(f"could not undo through the console session ({e}); sign in with scripts/team-demo.sh login and run this again")
left = d.mac_rules(vm)
print("kernel rules for this Mac (10.66.0.2):", left or "none")
if os.path.exists(d.STATE):
    os.remove(d.STATE)
    print("removed the demo state file", d.STATE)
sys.exit(1 if left else 0)
PY
