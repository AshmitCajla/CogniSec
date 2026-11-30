"""Live traffic simulator for demos: benign background traffic plus scripted attack
campaigns (scan -> brute force -> C2 -> exfiltration kill-chain, DDoS bursts), Zero Trust
access requests and authentication failures. Flows are time-stamped "now" and pushed
through the real NGFW pipeline, so everything on the dashboard is produced by the models.
"""
from __future__ import annotations

import logging
import random
import threading
import time

import numpy as np
import pandas as pd

from .data.synthetic import TrafficGenerator
from .zerotrust.pdp import AccessRequest

log = logging.getLogger("ngfw.sim")

CAMPAIGNS = [
    ("Reconnaissance sweep", [("PORTSCAN", 40)]),
    ("Volumetric DDoS", [("DDOS", 60)]),
    ("Application DoS", [("DOS", 25)]),
    ("SSH brute force", [("BRUTEFORCE", 25)]),
    ("Web exploitation", [("WEB_ATTACK", 15)]),
    ("Botnet C2 beaconing", [("BOTNET_C2", 12)]),
    ("Malware drop + C2", [("MALWARE_DELIVERY", 4), ("BOTNET_C2", 8)]),
    ("Insider exfiltration", [("EXFILTRATION", 10)]),
]


class Simulator:
    def __init__(self, ngfw, rate: float = 25.0, attack_every_s: float = 20.0, seed: int = 11):
        self.ngfw = ngfw
        self.gen = TrafficGenerator(seed=seed)
        self.rate = rate
        self.attack_every = attack_every_s
        self.running = False
        self.thread: threading.Thread | None = None
        self.queue: list[str] = []
        self.current = None
        self.rng = random.Random(seed)
        self.last_attack = time.time()
        self._demo: list[tuple] = []
        # device posture: a few unmanaged / unpatched endpoints
        for i, (u, info) in enumerate(self.gen.topo.users.items()):
            bad = i % 13 == 5
            self._demo.append((u, info["role"], info["device"], not bad))

    def start(self) -> None:
        if not self.running:
            self.running = True
            # demo identities and devices are only added if the simulator is actually started
            for user, role, device, compliant in self._demo:
                if self.ngfw.pdp.policy["roles"].get(role) is not None:
                    self.ngfw.pdp.set_identity(user, role)
                self.ngfw.pdp.set_posture(device, compliant, None if compliant else "EDR agent missing",
                                          source="simulator")
            self._demo = []
            self.thread = threading.Thread(target=self._loop, daemon=True)
            self.thread.start()

    def stop(self) -> None:
        self.running = False

    def trigger(self, name: str | None = None) -> str:
        camp = next((c for c in CAMPAIGNS if c[0] == name), None) or self.rng.choice(CAMPAIGNS)
        for cls, n in camp[1]:
            self.queue.extend([cls] * n)
        self.current = camp[0]
        self.ngfw._event({"type": "campaign", "severity": "info", "ts": time.time(), "name": camp[0]})
        return camp[0]

    def _access_requests(self) -> None:
        users = list(self.gen.topo.users.items())
        u, info = self.rng.choice(users)
        resources = [r for r, cfg in self.ngfw.pdp.policy["resources"].items()]
        res = self.rng.choice(resources)
        cfg = self.ngfw.pdp.policy["resources"][res]
        action = self.rng.choice(cfg["actions"])
        if cfg.get("jit_only") and info["role"] in cfg["roles"] and self.rng.random() < 0.5:
            self.ngfw.pdp.request_jit(u, info["role"], res, [action], "ticket OPS-" + str(self.rng.randint(100, 999)), 30)
        d = self.ngfw.pdp.evaluate(AccessRequest(user=u, role=info["role"], device=info["device"], resource=res,
                                                 action=action, mfa_passed=self.rng.random() < 0.7,
                                                 src_ip=info["device"]))
        self.ngfw._event({"type": "zt_access", "severity": {"ALLOW": "info", "STEP_UP": "low", "DENY": "medium"}[d.decision],
                          **d.to_dict()})
        if self.rng.random() < 0.08:
            victim = self.rng.choice(users)[0]
            for _ in range(self.rng.randint(1, 4)):
                self.ngfw.ueba.observe_auth_failure(victim)

    def _loop(self) -> None:
        tick = 0.5
        while self.running:
            t0 = time.time()
            n = max(1, int(np.random.poisson(self.rate * tick)))
            classes = []
            for _ in range(n):
                classes.append(self.queue.pop(0) if self.queue and self.rng.random() < 0.6 else "BENIGN")
            if not self.queue and time.time() - self.last_attack > self.attack_every:
                self.last_attack = time.time()
                self.trigger()
            rows, seqs = [], []
            now = time.time()
            for c in classes:
                r, s = self.gen.flow(c, ts=now + self.rng.random() * tick)
                rows.append(r)
                seqs.append(s)
            try:
                self.ngfw.process(pd.DataFrame(rows), np.stack(seqs))
                if self.rng.random() < 0.5:
                    self._access_requests()
            except Exception:
                log.exception("simulator tick failed")
            time.sleep(max(0.0, tick - (time.time() - t0)))
