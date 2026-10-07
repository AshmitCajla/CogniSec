"""Train the DQN firewall-policy agent on top of a trained detection engine and compare it
with a static threshold rule.

  python -m scripts.train_rl --model artifacts/model --episodes 4000

Detector outputs are perturbed for a fraction of flows (``--drift``) to emulate concept
drift / a less certain detector in production; that is exactly where a context-aware
policy should beat a fixed threshold.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402

from ngfw.data.schema import ATTACK_CLASSES  # noqa: E402
from ngfw.data.synthetic import TrafficGenerator  # noqa: E402
from ngfw.models.engine import DetectionEngine  # noqa: E402
from ngfw.rl.agent import CRITICALITY, DQNAgent, FirewallEnv, RewardModel, ThresholdPolicy, evaluate_policy  # noqa: E402
from ngfw.zerotrust.pdp import PolicyDecisionPoint  # noqa: E402

VOLUMETRIC = {"DOS", "DDOS"}


def build_episodes(eng: DetectionEngine, n_flows: int, seed: int, drift: float) -> list[list[dict]]:
    rng = np.random.default_rng(seed)
    gen = TrafficGenerator(seed=seed)
    df, S = gen.dataset(n_flows)
    dets = eng.predict(df, S)
    pdp = PolicyDecisionPoint(os.path.join(os.path.dirname(__file__), "..", "config", "policy.yaml"))
    pool: dict[str, list[dict]] = {c: [] for c in ATTACK_CLASSES}
    for (_, row), d in zip(df.iterrows(), dets):
        probs = np.array([d.probs[c] for c in ATTACK_CLASSES])
        if rng.random() < drift:  # emulate drift: blend with a random distribution
            probs = 0.45 * probs + 0.55 * rng.dirichlet(np.ones(len(probs)) * 0.3)
        mal = row["label"] != "BENIGN"
        internal_actor = row["label"] in ("BOTNET_C2", "EXFILTRATION")
        pool[row["label"]].append({
            "probs": probs.astype(np.float32), "threat": float(1 - probs[0]), "anomaly": d.anomaly_score,
            "user_risk": float(rng.uniform(30, 85) if internal_actor else rng.uniform(0, 30)),
            "crit": CRITICALITY.get(pdp.segment_of(row["dst_ip"]), 0.2), "enc": float(row["is_encrypted"]),
            "malicious": mal, "volumetric": row["label"] in VOLUMETRIC})
    episodes = []
    for _ in range(3000):
        c = "BENIGN" if rng.random() < 0.5 else rng.choice([k for k in ATTACK_CLASSES[1:] if pool[k]])
        L = int(rng.integers(3, 16))
        idx = rng.integers(0, len(pool[c]), L)
        episodes.append([pool[c][i] for i in idx])
    return episodes


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="artifacts/model")
    ap.add_argument("--episodes", type=int, default=4000)
    ap.add_argument("--flows", type=int, default=12000)
    ap.add_argument("--drift", type=float, default=0.25)
    ap.add_argument("--seed", type=int, default=21)
    a = ap.parse_args()
    eng = DetectionEngine.load(a.model)
    eps = build_episodes(eng, a.flows, a.seed, a.drift)
    train_eps, test_eps = eps[:2400], eps[2400:]
    reward = RewardModel()
    agent = DQNAgent(seed=a.seed)
    agent.train(FirewallEnv(train_eps, reward, seed=a.seed), episodes=a.episodes)
    test_env = FirewallEnv(test_eps, reward)
    results = {"dqn": evaluate_policy(agent, test_env)}
    for tau in (0.3, 0.5, 0.7, 0.9):
        results[f"threshold_{tau}"] = evaluate_policy(ThresholdPolicy(tau), test_env)
    agent.save(os.path.join(a.model, "rl_policy.pt"))
    with open(os.path.join(a.model, "rl_report.json"), "w") as f:
        json.dump(results, f, indent=2)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
