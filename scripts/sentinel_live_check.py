"""Send marked test events to a real Microsoft Sentinel workspace through CogniSecure's connector.

    python -m scripts.sentinel_live_check ~/.config/cognisecure/sentinel.env

The file comes from deploy/sentinel/azure-setup.sh. It holds the application's secret, so it must be
readable only by you (chmod 600) and must not be inside the repository. This script never prints it.
It sends one alert and one audit event, both carrying a run marker, through the same code the product
uses (ngfw.integrations.siem.SiemForwarder), then prints the KQL query that should find them.
"""
from __future__ import annotations

import os
import stat
import sys
import time
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def load(path: str) -> dict:
    path = os.path.realpath(os.path.expanduser(path))
    if path.startswith(ROOT + os.sep):
        sys.exit("refusing: keep the secrets file outside the repository")
    if stat.S_IMODE(os.stat(path).st_mode) & 0o077:
        sys.exit(f"refusing: {path} can be read by other users; run: chmod 600 {path}")
    env = {}
    with open(path) as f:
        for line in f:
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.strip().split("=", 1)
                env[k] = v
    need = ["SENTINEL_DCE_URL", "SENTINEL_DCR_ID", "AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET"]
    missing = [k for k in need if not env.get(k)]
    if missing:
        sys.exit(f"missing in {path}: {', '.join(missing)}")
    return env


def main() -> int:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    env = load(sys.argv[1])
    from ngfw.integrations.siem import SiemForwarder
    run = f"cs-sentinel-{uuid.uuid4().hex[:10]}"
    now = time.time()
    f = SiemForwarder({k: v for k, v in env.items() if k.startswith(("SENTINEL_DCE", "SENTINEL_DCR", "SENTINEL_STREAM", "AZURE_"))})
    assert f.enabled == ["sentinel"], f.enabled
    f.send({"type": "flow", "ts": now, "label": "PORTSCAN", "severity": "high", "action": "BLOCK", "src_ip": "203.0.113.66",
            "dst_ip": "10.66.2.10", "dst_port": 22, "confidence": 1.0, "enforcement": "simulated", "flow_id": f"{run}-alert",
            "rationale": f"sentinel live check {run}: port scan test event"})
    f.send({"type": "admin", "ts": now, "action": "RULE_ADD", "by": "sentinel-check", "severity": "medium",
            "rationale": f"sentinel live check {run}: audit test event"})
    f.flush(120)
    st = f.status()["connectors"]["sentinel"]
    secret = env["AZURE_CLIENT_SECRET"]
    err = (st["last_error"] or "").replace(secret, "[secret]")
    if st["errors"] or st["sent"] != 2:
        print(f"FAIL: sent {st['sent']}, failed {st['errors']}: {err}")
        print("A 403 right after setup usually means the role assignment has not applied yet; wait and try again.")
        return 1
    print(f"PASS: Azure accepted 2 events (HTTP 204) for run {run}.")
    print("Ingestion takes a few minutes the first time. Then run this in Sentinel > Logs:\n")
    print(f'CogniSecure_CL\n| where Rationale has "{run}"\n| project TimeGenerated, Kind, Label, SrcIp, UserName, Rationale\n')
    print("Expected: 2 rows (Kind alert and audit).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
