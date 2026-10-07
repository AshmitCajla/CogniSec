"""Deep Reinforcement Learning firewall-policy optimiser (DQN).

Problem: a static "block if score > tau" rule ignores context (asset criticality, user
risk, repeat offences, how costly a false block is). The agent learns *which enforcement
action* to take for each detection:

    actions = ALLOW | MONITOR | RATE_LIMIT | BLOCK

Environment (``FirewallEnv``): an episode is the stream of flows from one source (an
attacker campaign or a normal user session). Blocking a source also stops its *future*
flows - good when it is an attacker (prevented damage accrues), costly when it is a
legitimate user (every later flow is a business disruption). This makes the problem
sequential (gamma > 0), not a one-shot classifier threshold.

State (16-d): 9 ensemble class probabilities, threat score, anomaly score, user risk,
asset criticality, encrypted flag, prior alerts from this source, rate-limited flag.
"""
from __future__ import annotations

import random
from collections import deque
from dataclasses import dataclass

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

from ..data.schema import ATTACK_CLASSES

ACTIONS = ["ALLOW", "MONITOR", "RATE_LIMIT", "BLOCK"]
# the state is the class probability vector followed by 7 scalars (threat, anomaly, user_risk,
# criticality, encrypted, prior_alerts, rate_limited); deriving these from the class count keeps
# everything consistent when attack classes are added. THREAT_IDX = first scalar after the probs.
N_CLASSES = len(ATTACK_CLASSES)
THREAT_IDX = N_CLASSES
STATE_DIM = N_CLASSES + 7

CRITICALITY = {"db": 1.0, "servers": 0.8, "finance": 0.8, "dev": 0.5, "corp": 0.4, "iot": 0.3, "internet": 0.2}


def make_state(probs: np.ndarray, threat: float, anomaly: float, user_risk: float, criticality: float,
               encrypted: float, prior_alerts: int, rate_limited: bool) -> np.ndarray:
    return np.concatenate([probs, [threat, min(anomaly, 10) / 10, user_risk / 100, criticality, encrypted,
                                   min(prior_alerts, 10) / 10, float(rate_limited)]]).astype(np.float32)


@dataclass
class RewardModel:
    """Business-impact reward. Tunable in the report's sensitivity analysis."""
    missed_attack: float = -10.0  # attack flow allowed (scaled by criticality)
    monitored_attack: float = -4.0
    rate_limited_attack: float = -2.0  # throttling a C2/exfil/exploit flow does not stop the damage
    rate_limited_volumetric: float = 2.0  # but is a proportionate answer to floods
    blocked_attack: float = 6.0
    prevented_future: float = 1.5  # per future attack flow prevented by an earlier block
    allowed_benign: float = 1.0
    monitored_benign: float = 0.6
    rate_limited_benign: float = -3.0
    blocked_benign: float = -12.0  # false-positive block (scaled by criticality)
    blocked_future_benign: float = -2.0

    def step(self, action: int, malicious: bool, volumetric: bool, crit: float) -> float:
        a = ACTIONS[action]
        m = 1.0 + crit
        if malicious:
            return {"ALLOW": self.missed_attack * m, "MONITOR": self.monitored_attack * m,
                    "RATE_LIMIT": self.rate_limited_volumetric if volumetric else self.rate_limited_attack,
                    "BLOCK": self.blocked_attack}[a]
        return {"ALLOW": self.allowed_benign, "MONITOR": self.monitored_benign,
                "RATE_LIMIT": self.rate_limited_benign, "BLOCK": self.blocked_benign * m}[a]


class FirewallEnv:
    """Replays pre-computed detector outputs grouped into per-source episodes."""

    def __init__(self, episodes: list[list[dict]], reward: RewardModel | None = None, seed: int = 0):
        self.episodes = episodes
        self.reward = reward or RewardModel()
        self.rng = random.Random(seed)

    def reset(self, ep: list[dict] | None = None) -> np.ndarray:
        self.ep = ep if ep is not None else self.rng.choice(self.episodes)
        self.t, self.alerts, self.rl = 0, 0, False
        return self._state()

    def _state(self) -> np.ndarray:
        f = self.ep[self.t]
        return make_state(f["probs"], f["threat"], f["anomaly"], f["user_risk"], f["crit"], f["enc"], self.alerts, self.rl)

    def step(self, action: int) -> tuple[np.ndarray | None, float, bool, dict]:
        f = self.ep[self.t]
        r = self.reward.step(action, f["malicious"], f["volumetric"], f["crit"])
        info = {"malicious": f["malicious"], "action": ACTIONS[action]}
        if f["threat"] > 0.5:
            self.alerts += 1
        if ACTIONS[action] == "RATE_LIMIT":
            self.rl = True
        if ACTIONS[action] == "BLOCK":  # remaining flows of this source are dropped
            rest = self.ep[self.t + 1:]
            r += sum(self.reward.prevented_future if g["malicious"] else self.reward.blocked_future_benign for g in rest)
            return None, r, True, info
        self.t += 1
        done = self.t >= len(self.ep)
        return (None if done else self._state()), r, done, info


class QNet(nn.Module):
    def __init__(self, d: int = STATE_DIM, n: int = len(ACTIONS)):
        super().__init__()
        self.net = nn.Sequential(nn.Linear(d, 128), nn.ReLU(), nn.Linear(128, 64), nn.ReLU(), nn.Linear(64, n))

    def forward(self, x):
        return self.net(x)


class DQNAgent:
    def __init__(self, gamma: float = 0.9, lr: float = 1e-3, seed: int = 0):
        torch.manual_seed(seed)
        self.q, self.target = QNet(), QNet()
        self.target.load_state_dict(self.q.state_dict())
        self.opt = torch.optim.Adam(self.q.parameters(), lr=lr)
        self.gamma = gamma
        self.buf: deque = deque(maxlen=50000)
        self.rng = random.Random(seed)

    def act(self, s: np.ndarray, eps: float = 0.0) -> int:
        if self.rng.random() < eps:
            return self.rng.randrange(len(ACTIONS))
        with torch.no_grad():
            return int(self.q(torch.from_numpy(s)[None]).argmax(1))

    def q_values(self, s: np.ndarray) -> dict[str, float]:
        with torch.no_grad():
            q = self.q(torch.from_numpy(s)[None])[0].numpy()
        return {a: round(float(v), 3) for a, v in zip(ACTIONS, q)}

    def learn(self, batch: int = 128) -> float:
        if len(self.buf) < batch:
            return 0.0
        b = self.rng.sample(self.buf, batch)
        s = torch.from_numpy(np.stack([x[0] for x in b]))
        a = torch.tensor([x[1] for x in b])
        r = torch.tensor([x[2] for x in b], dtype=torch.float32)
        s2 = torch.from_numpy(np.stack([x[3] if x[3] is not None else np.zeros(STATE_DIM, np.float32) for x in b]))
        done = torch.tensor([x[3] is None for x in b], dtype=torch.float32)
        q = self.q(s).gather(1, a[:, None])[:, 0]
        with torch.no_grad():  # Double DQN target
            a2 = self.q(s2).argmax(1, keepdim=True)
            tgt = r + self.gamma * (1 - done) * self.target(s2).gather(1, a2)[:, 0]
        loss = F.smooth_l1_loss(q, tgt)
        self.opt.zero_grad()
        loss.backward()
        nn.utils.clip_grad_norm_(self.q.parameters(), 10)
        self.opt.step()
        return float(loss.detach())

    def train(self, env: FirewallEnv, episodes: int = 3000, eps_start: float = 1.0, eps_end: float = 0.02,
              sync_every: int = 200, log_every: int = 500) -> list[float]:
        returns = []
        for ep in range(episodes):
            eps = eps_end + (eps_start - eps_end) * max(0.0, 1 - ep / (0.6 * episodes))
            s, done, tot = env.reset(), False, 0.0
            while not done:
                a = self.act(s, eps)
                s2, r, done, _ = env.step(a)
                self.buf.append((s, a, r, s2))
                s, tot = s2, tot + r
                self.learn()
            returns.append(tot)
            if ep % sync_every == 0:
                self.target.load_state_dict(self.q.state_dict())
            if log_every and ep % log_every == 0:
                print(f"[dqn] episode {ep} eps={eps:.2f} avg_return(100)={np.mean(returns[-100:]):.2f}")
        return returns

    def save(self, path: str) -> None:
        torch.save(self.q.state_dict(), path)

    @classmethod
    def load(cls, path: str) -> "DQNAgent":
        a = cls()
        a.q.load_state_dict(torch.load(path, weights_only=True))
        a.q.eval()
        return a


class ThresholdPolicy:
    """Baseline: classic static rule."""

    def __init__(self, tau: float = 0.5):
        self.tau = tau

    def act(self, s: np.ndarray, eps: float = 0.0) -> int:
        return 3 if s[THREAT_IDX] >= self.tau else 0


def evaluate_policy(policy, env: FirewallEnv) -> dict:
    tot, fp_blocks, missed, blocked_attacks, flows = 0.0, 0, 0, 0, 0
    mix = {a: 0 for a in ACTIONS}
    for ep in env.episodes:
        s, done = env.reset(ep), False
        while not done:
            a = policy.act(s, 0.0)
            f = env.ep[env.t]
            s, r, done, info = env.step(a)
            tot += r
            flows += 1
            mix[ACTIONS[a]] += 1
            if ACTIONS[a] == "BLOCK":
                fp_blocks += int(not f["malicious"])
                blocked_attacks += int(f["malicious"])
            if ACTIONS[a] == "ALLOW" and f["malicious"]:
                missed += 1
    return {"total_reward": round(tot, 1), "reward_per_episode": round(tot / len(env.episodes), 3),
            "false_positive_blocks": fp_blocks, "attack_flows_blocked": blocked_attacks,
            "attack_flows_allowed": missed, "decisions": flows, "action_mix": mix}
