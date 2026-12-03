"""Fill a throwaway CogniSecure instance with 24 hours of synthetic traffic, then serve the console.

For screenshots and viva demos of the Threat analytics page. The flows come from the product's own
traffic generator (ngfw/data/synthetic.py) and are pushed through the real pipeline, so every
detection, block, approval request and audit record is produced by the product itself. Only the
traffic is synthetic, and its timestamps are spread over the last 24 hours.

    python -m scripts.analytics_demo --dir /tmp/cs-demo --port 8090

Never point --dir at real data: it creates its own state, audit log and accounts there.
"""
from __future__ import annotations

import argparse
import os
import random
import secrets
import sys
import time

CAMPAIGN_HOURS = {      # hours ago -> attack classes in that hour
    22: ["PORTSCAN"] * 30, 19: ["BRUTEFORCE"] * 20, 16: ["WEB_ATTACK"] * 12, 13: ["BOTNET_C2"] * 10,
    11: ["PORTSCAN"] * 25 + ["BRUTEFORCE"] * 10, 8: ["DOS"] * 20, 6: ["MALWARE_DELIVERY"] * 4 + ["BOTNET_C2"] * 8,
    4: ["EXFILTRATION"] * 10, 2: ["DDOS"] * 40, 1: ["PORTSCAN"] * 30 + ["WEB_ATTACK"] * 8, 0: ["BRUTEFORCE"] * 25,
}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dir", required=True, help="an empty folder for this demo's state")
    ap.add_argument("--port", type=int, default=8090)
    ap.add_argument("--password", default=None, help="password for the demo users (default: random, printed)")
    a = ap.parse_args()
    os.makedirs(a.dir, exist_ok=True)
    if os.listdir(a.dir):
        sys.exit(f"{a.dir} is not empty")
    password = a.password or secrets.token_urlsafe(12)
    os.environ.update({
        "NGFW_ENV": "dev", "NGFW_STATE": "sqlite", "NGFW_STATE_PATH": f"{a.dir}/state.db",
        "NGFW_AUDIT": f"{a.dir}/audit.jsonl", "NGFW_AUDIT_KEY": secrets.token_hex(32),
        "NGFW_MFA_KEY": secrets.token_hex(32), "JWT_SECRET": secrets.token_hex(32), "NGFW_BACKUP_DIR": f"{a.dir}/backups",
        "NGFW_DETECTOR": "ensemble", "NGFW_MODE": "assisted", "NGFW_MIN_FREE_MB": "0", "SIM_AUTOSTART": "0"})
    os.environ.pop("AUTH_DISABLED", None)
    import numpy as np
    import pandas as pd
    import uvicorn

    from ngfw.api import server
    from ngfw.data.synthetic import TrafficGenerator
    from ngfw.security.auth import Identity
    from ngfw.state.store import SQLiteStore
    ident = Identity(SQLiteStore(f"{a.dir}/state.db"))
    for user, role in (("admin", "admin"), ("analyst", "analyst"), ("viewer", "viewer")):
        ident.create_user(user, password, role)
    n = server.ngfw()
    gen, rng = TrafficGenerator(seed=5), random.Random(5)
    now = time.time()
    for hours_ago in range(23, -1, -1):
        classes = ["BENIGN"] * 80 + CAMPAIGN_HOURS.get(hours_ago, [])
        start = now - hours_ago * 3600 - 3500
        rows, seqs = [], []
        for c in classes:
            r, s = gen.flow(c, ts=start + rng.random() * 3400)
            rows.append(r)
            seqs.append(s)
        order = sorted(range(len(rows)), key=lambda i: rows[i]["ts"])
        n.process(pd.DataFrame([rows[i] for i in order]), np.stack([seqs[i] for i in order]))
    print(f"demo ready on http://127.0.0.1:{a.port}  users: admin, analyst, viewer  password: {password}", flush=True)
    uvicorn.run(server.app, host="127.0.0.1", port=a.port, log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
