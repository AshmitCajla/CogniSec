"""User & Entity Behaviour Analytics: continuous per-user risk scoring (0-100).

Each user/entity keeps an exponentially-weighted behavioural baseline:
  * activity-hour histogram (24 bins)          -> off-hours activity
  * EWMA mean/variance of bytes sent per flow   -> abnormal upload volume (exfiltration)
  * set of known destinations and devices       -> novelty
  * failed-authentication counter (decaying)    -> credential attacks
  * AI detections attributed to the entity      -> compromise evidence
Signals are combined with a noisy-OR so independent weak signals add up while no single
signal saturates the score; the score decays back toward baseline over time.
"""
from __future__ import annotations

import math
import time
from collections import defaultdict
from dataclasses import dataclass, field

WEIGHTS = {
    "off_hours": 0.25,
    "volume": 0.35,
    "new_destination": 0.10,
    "new_device": 0.30,
    "failed_auth": 0.45,
    "threat_detection": 0.85,
    "device_posture": 0.30,
}


@dataclass
class Profile:
    entity: str
    hours: list[float] = field(default_factory=lambda: [1.0] * 24)
    bytes_mean: float = 0.0
    bytes_var: float = 1.0
    n: int = 0
    destinations: set = field(default_factory=set)
    devices: set = field(default_factory=set)
    failed_auth: float = 0.0
    threat: float = 0.0
    last_update: float = field(default_factory=time.time)
    risk: float = 0.0
    factors: dict = field(default_factory=dict)
    history: list = field(default_factory=list)  # (ts, risk) for the dashboard timeline


class UEBA:
    def __init__(self, alpha: float = 0.05, half_life_s: float = 900.0, warmup: int = 20,
                 max_entities: int = 5000):
        self.max_entities = max_entities
        self.alpha = alpha
        self.half_life = half_life_s
        self.warmup = warmup
        self.profiles: dict[str, Profile] = defaultdict(lambda: Profile(entity="?"))
        self.device_posture: dict[str, dict] = {}

    def snapshot(self) -> dict:
        rows = []
        for p in list(self.profiles.values()):
            rows.append({**vars(p), "destinations": list(p.destinations)[-500:], "devices": list(p.devices)[-50:],
                         "history": p.history[-60:]})
        return {"profiles": rows}

    def restore(self, data: dict | None) -> None:
        for d in (data or {}).get("profiles", []):
            self.profiles[d["entity"]] = Profile(**{**d, "destinations": set(d["destinations"]),
                                                    "devices": set(d["devices"])})

    def profile(self, entity: str) -> Profile:
        if entity not in self.profiles and len(self.profiles) >= self.max_entities:
            # user names come from traffic, so stay bounded: drop the longest-idle entity
            del self.profiles[min(self.profiles, key=lambda k: self.profiles[k].last_update)]
        p = self.profiles[entity]
        p.entity = entity
        return p

    def _decay(self, p: Profile, now: float) -> None:
        dt = max(0.0, now - p.last_update)
        k = 0.5 ** (dt / self.half_life)
        p.failed_auth *= k
        p.threat *= k
        p.last_update = now

    def observe_flow(self, entity: str, *, ts: float, bytes_out: float, dst: str, device: str,
                     threat_score: float = 0.0, now: float | None = None, trusted_score: bool = True) -> Profile:
        """``trusted_score=False`` means the AI is not validated here. Its score then cannot raise
        risk, which could end a session, but the flow still isn't learned as normal behaviour."""
        now = now or time.time()
        p = self.profile(entity)
        self._decay(p, now)
        hour = int((ts // 3600) % 24)
        f: dict[str, float] = {}
        # --- score BEFORE learning from this event (otherwise attacks become the baseline)
        if p.n >= self.warmup:
            tot = sum(p.hours)
            f["off_hours"] = max(0.0, 1.0 - (p.hours[hour] / tot) * 24 / 1.5)
            z = (math.log1p(bytes_out) - p.bytes_mean) / math.sqrt(p.bytes_var + 1e-6)
            f["volume"] = min(1.0, max(0.0, (z - 2.0) / 3.0))
            f["new_destination"] = 0.0 if dst in p.destinations else 0.5
            f["new_device"] = 0.0 if device in p.devices else 1.0
        if threat_score > 0.5 and trusted_score:
            p.threat = max(p.threat, threat_score)
        f["threat_detection"] = p.threat
        f["failed_auth"] = min(1.0, p.failed_auth / 5.0)
        posture = self.device_posture.get(device)
        if posture is not None:
            f["device_posture"] = 0.0 if posture.get("compliant", True) else 1.0
        # --- learn (only from traffic the detector considers benign)
        if threat_score < 0.5:
            p.hours[hour] = p.hours[hour] * (1 - self.alpha) + 1.0
            x = math.log1p(bytes_out)
            if p.n == 0:
                p.bytes_mean = x
            d = x - p.bytes_mean
            p.bytes_mean += self.alpha * d
            p.bytes_var = (1 - self.alpha) * (p.bytes_var + self.alpha * d * d)
            if len(p.destinations) < 5000:
                p.destinations.add(dst)
            p.devices.add(device)
            p.n += 1
        self._combine(p, f, now)
        return p

    def observe_auth_failure(self, entity: str, now: float | None = None) -> Profile:
        now = now or time.time()
        p = self.profile(entity)
        self._decay(p, now)
        p.failed_auth += 1.0
        self._combine(p, {**p.factors, "failed_auth": min(1.0, p.failed_auth / 5.0)}, now)
        return p

    def _combine(self, p: Profile, f: dict, now: float, record: bool = True) -> None:
        survive = 1.0
        for k, v in f.items():
            survive *= 1.0 - WEIGHTS.get(k, 0.2) * max(0.0, min(1.0, v))
        p.risk = round(100.0 * (1.0 - survive), 1)
        p.factors = {k: round(v, 3) for k, v in f.items() if v > 0}
        if not record:
            return
        p.history.append((now, p.risk))
        if len(p.history) > 500:
            p.history = p.history[-500:]

    def risk(self, entity: str) -> float:
        p = self.profiles.get(entity)
        if p is None:
            return 10.0  # unknown entity: never fully trusted
        now = time.time()
        self._decay(p, now)
        f = dict(p.factors)
        f["threat_detection"], f["failed_auth"] = p.threat, min(1.0, p.failed_auth / 5.0)
        self._combine(p, f, now, record=False)
        return p.risk

    def top(self, n: int = 10) -> list[dict]:
        rows = sorted(self.profiles.values(), key=lambda p: -p.risk)[:n]
        return [{"entity": p.entity, "risk": p.risk, "factors": p.factors, "observations": p.n} for p in rows]
