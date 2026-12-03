"""A deep-reinforcement-learning firewall policy, trained offline on recorded sessions and compared with the
gateway's fixed policy on held-out sessions (docs/PROPOSAL_ML_RESULTS.md). Advisory only: nothing here is
loaded by the gateway.

    python -m scripts.proposal_ml_drl --data DATASET_DIR --model artifacts/flow_model \
        --out artifacts/experiments/proposal-ml/drl

Episodes. One episode is the flows of one source address in one recorded session and one view, in the
order they were captured (at most the first 300). Each flow carries what the gateway would see: the
shipped flow model's class probabilities and calibrated attack score. Labels come from the session
manifests (who sent the traffic), as in every round.

* Training episodes: the ``select`` and ``calibrate`` sessions (the shipped model was not trained on them).
* Held-out episodes: the ten round 4 test sessions (r4test-*, eight tools never used in any training)
  and CTU-Normal-27 (real normal traffic). Used once, after training.
* Views: ``normal`` and ``mixed``. Both keep each source's own address; ``mixed`` changes only the
  recent-activity (context) features, so every source appears once in each view. No episode mixes normal
  and attack flows (the ``shared`` kind stays empty).

The agent is the project's double DQN (``ngfw/rl/agent.py``) with its reward model unchanged, trained by
replaying the recorded episodes (seeds 0, 1, 2). Replay cannot show how an attacker would react to being
blocked or rate-limited; that is a limit of offline training on recordings.

Policies compared on the same held-out episodes:
* fixed: the gateway's threshold policy (``FlowPipeline._policy_action`` without an agent)
* block after k alerts, k = 1, 3, 5 (simple baselines, fixed in advance)
* DQN, and DQN with the gateway's guard-rail (never block a flow the detector calls benign)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402
import torch  # noqa: E402

from ngfw.data.capture_dataset import load  # noqa: E402
from ngfw.data.schema import ATTACK_CLASSES  # noqa: E402
from ngfw.models.flow_engine import FlowEngine  # noqa: E402
from ngfw.rl.agent import ACTIONS, DQNAgent, FirewallEnv, RewardModel, make_state  # noqa: E402

MAX_LEN = 300
CRIT = 0.4          # the asset criticality of the lab servers is not recorded; one value for every flow
VOLUMETRIC = {ATTACK_CLASSES.index("DOS"), ATTACK_CLASSES.index("DDOS")}
TRAIN_EPISODES = 6000
BLOCK, RATE_LIMIT, MONITOR, ALLOW = (ACTIONS.index(a) for a in ("BLOCK", "RATE_LIMIT", "MONITOR", "ALLOW"))


def episodes(d: dict, eng: FlowEngine, views=("normal", "mixed")) -> list[dict]:
    P, score = eng.score_matrix(d["X"])
    groups = defaultdict(list)
    for i in range(len(d["y"])):
        if d["view"][i] in views:
            groups[(str(d["capture"][i]), str(d["view"][i]), str(d["src"][i]))].append(i)
    out = []
    for (cap, view, src), idx in sorted(groups.items()):
        idx = idx[:MAX_LEN]
        flows = []
        for i in idx:
            s, p = float(score[i]), P[i]
            rest = p[1:].sum()
            probs = np.r_[1 - s, p[1:] / rest * s if rest > 0 else p[1:]].astype(np.float32)   # as FlowEngine.predict
            flows.append({"probs": probs, "threat": s, "anomaly": 0.0, "user_risk": 0.0, "crit": CRIT, "enc": 0.0,
                          "malicious": bool(d["y"][i] != 0), "volumetric": int(d["y"][i]) in VOLUMETRIC,
                          "label": 1 + int(p[1:].argmax()) if s >= eng.threshold else 0})
        kinds = {f["malicious"] for f in flows}
        out.append({"capture": cap, "view": view, "src": src, "flows": flows,
                    "kind": "attacker" if kinds == {True} else "normal" if kinds == {False} else "shared",
                    "tools": sorted(set(d["tool"][idx].tolist()) - {"normal"})})
    return out


class Env(FirewallEnv):
    """The project's environment, counting alerts at the shipped model's threshold, as the gateway does."""

    def __init__(self, eps, threshold, seed=0):
        super().__init__([e["flows"] for e in eps], RewardModel(), seed)
        self.threshold = threshold

    def step(self, action):
        f = self.ep[self.t]
        alerts = self.alerts + int(f["threat"] >= self.threshold)
        s2, r, done, info = super().step(action)
        self.alerts = alerts
        if s2 is not None:
            s2 = self._state()
        return s2, r, done, info


class Fixed:
    """FlowPipeline._policy_action with no agent."""

    def __init__(self, thr):
        self.thr = thr

    def act(self, f, alerts):
        t = f["threat"]
        if f["label"] in VOLUMETRIC and t >= self.thr:
            return RATE_LIMIT if t < 0.9 else BLOCK      # confidence of an alert = its score
        if t >= max(self.thr, 0.8):
            return BLOCK
        return MONITOR if t >= self.thr else ALLOW


class AfterK:
    def __init__(self, thr, k):
        self.thr, self.k = thr, k

    def act(self, f, alerts):
        return BLOCK if alerts + int(f["threat"] >= self.thr) >= self.k else ALLOW


class Agent:
    def __init__(self, agent, thr, guard):
        self.agent, self.thr, self.guard = agent, thr, guard

    def act(self, f, alerts, rate_limited=False):
        s = make_state(f["probs"], f["threat"], 0.0, 0.0, CRIT, 0.0, alerts, rate_limited)
        a = self.agent.act(s, 0.0)
        if self.guard and f["label"] == 0 and a in (BLOCK, RATE_LIMIT) and f["threat"] < self.thr:
            a = MONITOR
        return a


def run_policy(policy, eps, thr) -> dict:
    rew = RewardModel()
    rows = []
    for e in eps:
        alerts, rl, total, blocked_at = 0, False, 0.0, None
        attack_flows_through, normal_flows_lost, rate_limited_normal = 0, 0, 0
        for t, f in enumerate(e["flows"]):
            a = policy.act(f, alerts, rl) if isinstance(policy, Agent) else policy.act(f, alerts)
            total += rew.step(a, f["malicious"], f["volumetric"], f["crit"])
            alerts += int(f["threat"] >= thr)
            if a == RATE_LIMIT:
                rl = True
                rate_limited_normal += int(not f["malicious"])
            if a == BLOCK:
                blocked_at = t
                rest = e["flows"][t:]
                normal_flows_lost = sum(not g["malicious"] for g in rest)
                total += sum(rew.prevented_future if g["malicious"] else rew.blocked_future_benign for g in rest[1:])
                break
            attack_flows_through += int(f["malicious"])
        first_attack = next((i for i, f in enumerate(e["flows"]) if f["malicious"]), None)
        rows.append({"kind": e["kind"], "view": e["view"], "blocked": blocked_at is not None, "blocked_at": blocked_at,
                     "first_attack": first_attack, "attack_flows_through": attack_flows_through,
                     "normal_flows_lost": normal_flows_lost, "rate_limited_normal_flows": rate_limited_normal,
                     "reward": total, "flows": len(e["flows"])})
    return summarise(rows)


def summarise(rows) -> dict:
    out = {}
    for view in ("normal", "mixed", "all"):
        r = [x for x in rows if view == "all" or x["view"] == view]
        if not r:
            continue
        s = {"episodes": len(r), "reward_per_episode": float(np.mean([x["reward"] for x in r]))}
        for kind in ("attacker", "normal", "shared"):
            k = [x for x in r if x["kind"] == kind]
            if not k:
                continue
            row = {"sources": len(k), "blocked": sum(x["blocked"] for x in k)}
            if kind != "normal":
                ttb = [x["blocked_at"] - x["first_attack"] for x in k if x["blocked"]]
                row.update(blocked_share=row["blocked"] / len(k),
                           flows_to_block_median=float(np.median(ttb)) if ttb else None,
                           flows_to_block_p90=float(np.percentile(ttb, 90)) if ttb else None,
                           attack_flows_let_through=sum(x["attack_flows_through"] for x in k))
            if kind != "attacker":
                row.update(normal_flows_lost_to_blocks=sum(x["normal_flows_lost"] for x in k),
                           rate_limited_normal_flows=sum(x["rate_limited_normal_flows"] for x in k))
            s[kind] = row
        out[view] = s
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--seeds", type=int, nargs="+", default=[0, 1, 2])
    a = ap.parse_args()
    if os.path.exists(os.path.join(a.out, "results.json")):
        sys.exit("results are never overwritten")
    os.makedirs(a.out, exist_ok=True)
    started = time.time()
    data, manifest = load(a.data)
    eng = FlowEngine.load(a.model)
    thr = eng.threshold
    train_eps = episodes(data["select"], eng) + episodes(data["calibrate"], eng)
    test_eps = episodes(data["test"], eng)
    ext_eps = episodes(data["external_test"], eng, views=("normal",))
    count = {name: {k: sum(e["kind"] == k for e in eps) for k in ("attacker", "normal", "shared")}
             for name, eps in (("train", train_eps), ("test_r4", test_eps), ("ctu_normal_27", ext_eps))}
    print(json.dumps(count), flush=True)
    res = {"dataset_id": manifest["dataset_id"], "detector": {"version": eng.manifest["model_version"], "threshold": thr},
           "episodes": count, "max_flows_per_episode": MAX_LEN, "train_episodes_sampled": TRAIN_EPISODES,
           "reward_model": RewardModel().__dict__, "criticality": CRIT, "plan": __doc__, "policies": {}}
    baselines = {"fixed_gateway_policy": Fixed(thr), **{f"block_after_{k}_alerts": AfterK(thr, k) for k in (1, 3, 5)}}
    for name, pol in baselines.items():
        res["policies"][name] = {"test_r4": run_policy(pol, test_eps, thr), "ctu_normal_27": run_policy(pol, ext_eps, thr),
                                 "train": run_policy(pol, train_eps, thr)}
    for seed in a.seeds:
        torch.manual_seed(seed)
        np.random.seed(seed)
        agent = DQNAgent(seed=seed)
        t0 = time.time()
        returns = agent.train(Env(train_eps, thr, seed), episodes=TRAIN_EPISODES, log_every=1000)
        agent.save(os.path.join(a.out, f"dqn_seed{seed}.pt"))
        for guard in (False, True):
            pol = Agent(agent, thr, guard)
            name = f"dqn_seed{seed}" + ("_with_guard_rail" if guard else "")
            res["policies"][name] = {"test_r4": run_policy(pol, test_eps, thr),
                                     "ctu_normal_27": run_policy(pol, ext_eps, thr),
                                     "train": run_policy(pol, train_eps, thr),
                                     "training": {"seconds": round(time.time() - t0, 1),
                                                  "mean_return_last_500": float(np.mean(returns[-500:]))}}
        print(seed, json.dumps(res["policies"][f"dqn_seed{seed}"]["test_r4"]["all"]), flush=True)
    res["seconds"] = round(time.time() - started, 1)
    with open(os.path.join(a.out, "results.json"), "w") as f:
        json.dump(res, f, indent=1, default=float)
    print("saved", a.out)


if __name__ == "__main__":
    main()
