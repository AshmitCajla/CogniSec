"""End-to-end networked federated learning over mTLS: one coordinator, N org clients, each in
its own process/thread, sharing only masked updates. Proves the aggregation the in-process
demo simulated actually works over the wire with authentication and key agreement.

  python -m scripts.federated_network --rounds 12
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402
import uvicorn  # noqa: E402

from ngfw.data.preprocess import Preprocessor, make_splits  # noqa: E402
from ngfw.data.schema import ATTACK_CLASSES  # noqa: E402
from ngfw.data.synthetic import TrafficGenerator  # noqa: E402
from ngfw.federated.certs import mint  # noqa: E402
from ngfw.federated.fedavg import evaluate, non_iid_split  # noqa: E402
from ngfw.federated.fl_client import FLClient  # noqa: E402
from ngfw.federated.fl_server import FLServer  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=12)
    ap.add_argument("--flows", type=int, default=15000)
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--tls", action="store_true", default=True)
    ap.add_argument("--out", default="artifacts/federated_network_report.json")
    a = ap.parse_args()
    orgs = ["bank", "hospital", "ministry"]
    certs = "artifacts/fl_certs"
    if not os.path.exists(os.path.join(certs, "ca.crt")):
        mint(orgs, certs)

    df, S = TrafficGenerator(seed=3).dataset(a.flows)
    sp = make_splits(df, S, Preprocessor(), seed=3)
    C, F = len(ATTACK_CLASSES), sp.X_tr.shape[1]
    nodes = non_iid_split(sp.X_tr, sp.y_tr, orgs, alpha=0.4, seed=3)

    server = FLServer(F, C, expected_nodes=len(orgs), rounds=a.rounds, clip=3.0, seed=3)
    cfg = uvicorn.Config(server.app(), host="127.0.0.1", port=a.port, log_level="warning",
                         ssl_certfile=f"{certs}/server.crt", ssl_keyfile=f"{certs}/server.key",
                         ssl_ca_certs=f"{certs}/ca.crt", ssl_cert_reqs=2)
    srv = uvicorn.Server(cfg)
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    while not srv.started:
        time.sleep(0.2)

    base = f"https://localhost:{a.port}"
    results = {}

    def run_client(node):
        c = FLClient(node.name, base, node.X, node.y, F, C, cert=(f"{certs}/{node.name}.crt",
                     f"{certs}/{node.name}.key"), ca=f"{certs}/ca.crt", local_epochs=2)
        results[node.name] = c.run()

    threads = [threading.Thread(target=run_client, args=(n,)) for n in nodes]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=300)

    final = evaluate(server.model, sp.X_te, sp.y_te)
    srv.should_exit = True
    out = {"transport": "HTTPS + mutual TLS", "secure_aggregation": "X25519 ECDH pairwise masks",
           "rounds_completed": server.round, "participants": orgs, "clients": results,
           "final_global_model": final, "round_history": server.history[-5:]}
    json.dump(out, open(a.out, "w"), indent=2, default=float)
    print(json.dumps({k: out[k] for k in ("transport", "secure_aggregation", "rounds_completed",
                                          "final_global_model")}, indent=2))
    print("saved", a.out)


if __name__ == "__main__":
    main()
