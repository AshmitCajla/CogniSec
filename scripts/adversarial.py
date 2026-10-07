"""Adversarial robustness / evasion evaluation (Phase 8).

Threat model: the attacker controls *their own* traffic shape - packet sizes, timing,
counts, rates - but not the defender's view of TLS certificates, port semantics or the
host graph. We run a projected-gradient (PGD, L-infinity in standardised feature units)
attack against a differentiable surrogate (the Transformer member, white-box) restricted
to attacker-controllable features and the packet sequence, and measure how often the
*full stacked ensemble* still raises an alert (transfer / grey-box setting).

  python -m scripts.adversarial --model artifacts/model
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402
import torch  # noqa: E402
import torch.nn.functional as F  # noqa: E402

from ngfw.data.schema import FLOW_FEATURES  # noqa: E402
from ngfw.data.synthetic import TrafficGenerator  # noqa: E402
from ngfw.models.engine import DetectionEngine  # noqa: E402

CONTROLLABLE = [f for f in FLOW_FEATURES if f not in ("dst_port_wellknown", "dst_port_norm", "proto_tcp", "proto_udp")]


def pgd(model, S, X, y, mask, eps: float, steps: int = 20):
    """Untargeted PGD pushing flows toward the BENIGN class (index 0)."""
    Xa, Sa = X.clone(), S.clone()
    alpha = eps / 8
    for _ in range(steps):
        Xa.requires_grad_(True)
        Sa.requires_grad_(True)
        loss = F.cross_entropy(model(Sa, Xa), torch.zeros_like(y))  # minimise loss of "benign"
        gx, gs = torch.autograd.grad(loss, [Xa, Sa])
        with torch.no_grad():
            Xa = Xa - alpha * gx.sign() * mask
            Sa = Sa - alpha * gs.sign() * 0.1  # sequence lives on a smaller scale
            Xa = X + (Xa - X).clamp(-eps, eps)
            Sa = S + (Sa - S).clamp(-eps * 0.1, eps * 0.1)
    return Xa.detach(), Sa.detach()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="artifacts/model")
    ap.add_argument("--flows", type=int, default=1500)
    ap.add_argument("--out", default="artifacts/adversarial_report.json")
    a = ap.parse_args()
    eng = DetectionEngine.load(a.model)
    surrogate = eng.nets["transformer"]
    df, S = TrafficGenerator(seed=77).dataset(a.flows, mix={
        "DOS": 1, "DDOS": 1, "PORTSCAN": 1, "BRUTEFORCE": 1, "WEB_ATTACK": 1, "BOTNET_C2": 1, "EXFILTRATION": 1,
        "MALWARE_DELIVERY": 1}, label_noise=0)
    X = torch.from_numpy(eng.pre.transform(df))
    St = torch.from_numpy(S)
    y = torch.zeros(len(df), dtype=torch.long)
    mask = torch.tensor([1.0 if f in CONTROLLABLE else 0.0 for f in eng.pre.features])
    src, dst = df["src_ip"].astype(str).to_numpy(), df["dst_ip"].astype(str).to_numpy()
    res = []
    for eps in (0.0, 0.1, 0.25, 0.5, 1.0):
        Xa, Sa = (X, St) if eps == 0 else pgd(surrogate, St, X, y, mask, eps)
        with torch.no_grad():
            p_sur = F.softmax(surrogate(Sa, Xa), -1).numpy()
        P = eng.predict_proba_matrix(Xa.numpy(), Sa.numpy(), src, dst)
        alert = (1 - P[:, 0]) >= eng.threshold
        ae = eng.ae.score(Xa).numpy() / eng.ae_stats["benign_p99"] if eng.ae is not None else np.zeros(len(df))
        caught = alert | (ae > eng.anomaly_ratio)
        res.append({"epsilon_std_units": eps,
                    "surrogate_detection": round(float((p_sur.argmax(1) != 0).mean()), 4),
                    "ensemble_detection": round(float(alert.mean()), 4),
                    "ensemble_plus_autoencoder": round(float(caught.mean()), 4)})
        print(res[-1])
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    json.dump({"threat_model": "PGD on attacker-controllable flow features + packet sequence, white-box surrogate "
                               "(Transformer), transferred to the stacked ensemble", "results": res},
              open(a.out, "w"), indent=2)


if __name__ == "__main__":
    main()
