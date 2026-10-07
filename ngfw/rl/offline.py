"""Offline RL: retrain the response policy from *logged real decisions* instead of the
simulator, so a deployed agent learns from what actually happened on the network.

The audit log records, per flow, the ensemble probabilities, threat/anomaly scores, user
risk, asset criticality, the action taken, and (via later flows / analyst feedback) whether
the source turned out malicious. This module reconstructs (state, action, reward, next_state)
transitions from those logs and trains the DQN with Conservative Q-Learning (CQL) - a
regulariser that penalises over-optimistic values for actions absent from the logs, which is
the standard guard against offline RL exploiting states it never really saw.

  python -m ngfw.rl.offline --audit artifacts/audit.jsonl --out artifacts/model/rl_policy_offline.pt

Before deployment the offline-trained policy runs in shadow mode (see ngfw.soar.safety) and is
compared to production with the ShadowComparator; it only becomes active after review.
"""
from __future__ import annotations

import argparse
import json

import numpy as np
import torch
import torch.nn.functional as F

from ..data.schema import ATTACK_CLASSES
from .agent import ACTIONS, STATE_DIM, DQNAgent, make_state

CRIT = {"db": 1.0, "servers": 0.8, "finance": 0.8, "dev": 0.5, "corp": 0.4, "iot": 0.3, "internet": 0.2}


def transitions_from_audit(path: str, feedback: dict[str, bool] | None = None) -> list[dict]:
    """Rebuild transitions from the hash-chained audit log.

    ``feedback`` maps src_ip -> was_actually_malicious (from analyst triage / later confirmed
    incidents). Without it we fall back to the recorded label as a weak reward signal.
    """
    feedback = feedback or {}
    trans = []
    with open(path) as f:
        for line in f:
            if not line.strip():
                continue
            rec = json.loads(line).get("record", {})
            if rec.get("type") != "flow" or "action" not in rec or "probs" not in rec:
                continue
            probs = np.array([rec["probs"].get(c, 0.0) for c in ATTACK_CLASSES], dtype=np.float32)
            crit = CRIT.get(rec.get("dst_segment", "internet"), 0.2)
            s = make_state(probs, rec.get("threat_score", 1 - probs[0]), rec.get("anomaly_score", 0.0),
                           rec.get("user_risk", 0.0), crit, float(rec.get("encrypted", False)),
                           0, rec.get("action") == "RATE_LIMIT")
            a = ACTIONS.index(rec["action"]) if rec["action"] in ACTIONS else 0
            gt = rec.get("ground_truth")
            malicious = feedback.get(rec.get("src_ip"), (gt is not None and gt != "BENIGN"))
            trans.append({"s": s, "a": a, "malicious": bool(malicious), "crit": crit})
    return trans


def reward(action: int, malicious: bool, crit: float) -> float:
    a = ACTIONS[action]
    if malicious:
        return {"ALLOW": -10 * (1 + crit), "MONITOR": -4 * (1 + crit), "RATE_LIMIT": 1.0, "BLOCK": 6.0}[a]
    return {"ALLOW": 1.0, "MONITOR": 0.6, "RATE_LIMIT": -3.0, "BLOCK": -12 * (1 + crit)}[a]


def train_offline(trans: list[dict], epochs: int = 40, batch: int = 128, cql_alpha: float = 1.0,
                  seed: int = 0) -> tuple[DQNAgent, dict]:
    """Conservative Q-Learning on logged transitions (treated as terminal one-step decisions,
    which matches how the firewall acts per flow)."""
    torch.manual_seed(seed)
    agent = DQNAgent(seed=seed)
    S = torch.from_numpy(np.stack([t["s"] for t in trans]))
    A = torch.tensor([t["a"] for t in trans])
    R = torch.tensor([reward(t["a"], t["malicious"], t["crit"]) for t in trans], dtype=torch.float32)
    n = len(trans)
    rng = np.random.default_rng(seed)
    losses = []
    for _ in range(epochs):
        idx = rng.permutation(n)
        for i in range(0, n, batch):
            b = idx[i:i + batch]
            sb, ab, rb = S[b], A[b], R[b]
            q_all = agent.q(sb)
            q_taken = q_all.gather(1, ab[:, None])[:, 0]
            bellman = F.smooth_l1_loss(q_taken, rb)  # terminal: target = reward
            # CQL: push down logsumexp over all actions, pull up the logged action's value
            cql = (torch.logsumexp(q_all, dim=1) - q_taken).mean()
            loss = bellman + cql_alpha * cql
            agent.opt.zero_grad()
            loss.backward()
            agent.opt.step()
            losses.append(float(loss.detach()))
    agent.target.load_state_dict(agent.q.state_dict())
    # policy summary on the logged states
    with torch.no_grad():
        acts = agent.q(S).argmax(1).numpy()
    mix = {a: int((acts == i).sum()) for i, a in enumerate(ACTIONS)}
    return agent, {"transitions": n, "final_loss": round(float(np.mean(losses[-50:])), 3), "action_mix": mix}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--audit", default="artifacts/audit.jsonl")
    ap.add_argument("--out", default="artifacts/model/rl_policy_offline.pt")
    ap.add_argument("--epochs", type=int, default=40)
    ap.add_argument("--cql-alpha", type=float, default=1.0)
    a = ap.parse_args()
    trans = transitions_from_audit(a.audit)
    if not trans:
        print("no usable transitions in audit log (need flow events with probs+action)")
        return
    agent, report = train_offline(trans, epochs=a.epochs, cql_alpha=a.cql_alpha)
    agent.save(a.out)
    print(json.dumps(report, indent=2))
    print("saved", a.out, "- run in shadow mode before activating")


if __name__ == "__main__":
    main()
