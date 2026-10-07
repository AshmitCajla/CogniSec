"""Zero-day experiment: hold one attack class out of training entirely, then measure how
often the deployed engine still raises an alert (any attack label, or ANOMALY from the
autoencoder) when that unseen attack appears.

  python -m scripts.zero_day --holdout EXFILTRATION
  python -m scripts.zero_day --holdout all        # every class in turn (slow)
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collections import Counter  # noqa: E402

import numpy as np  # noqa: E402

from ngfw.data.preprocess import Preprocessor, make_splits  # noqa: E402
from ngfw.data.schema import ATTACK_CLASSES  # noqa: E402
from ngfw.data.synthetic import DEFAULT_MIX, TrafficGenerator  # noqa: E402
from ngfw.models.engine import DetectionEngine  # noqa: E402


def run(holdout: str, flows: int, epochs: int, seed: int) -> dict:
    mix = {k: v for k, v in DEFAULT_MIX.items() if k != holdout}
    df, S = TrafficGenerator(seed=seed).dataset(flows, mix=mix, label_noise=0)
    pre = Preprocessor()
    sp = make_splits(df, S, pre, seed=seed)
    eng = DetectionEngine.train(sp, pre, members=["cnn", "transformer", "gnn", "ae"], epochs=epochs, seed=seed)
    gen = TrafficGenerator(seed=seed + 1)
    novel, Sn = gen.dataset(600, mix={holdout: 0.5, "BENIGN": 0.5}, label_noise=0)
    dets = eng.predict(novel, Sn)
    is_novel = (novel["label"] == holdout).to_numpy()
    alerts = [d.label != "BENIGN" for d in dets]
    got = Counter(d.label for d, n in zip(dets, is_novel) if n)
    ae = np.array([d.anomaly_score for d in dets])
    sweep = [{"ae_threshold_x_p99": t, "unseen_attack_flagged": round(float((ae[is_novel] > t).mean()), 4),
              "benign_flagged": round(float((ae[~is_novel] > t).mean()), 4)} for t in (1.5, 2, 3, 4, 6)]
    return {
        "holdout": holdout,
        "alert_rate_on_unseen_attack": round(sum(a for a, n in zip(alerts, is_novel) if n) / is_novel.sum(), 4),
        "anomaly_detector_share": round(got.get("ANOMALY", 0) / is_novel.sum(), 4),
        "false_positive_rate_benign": round(sum(a for a, n in zip(alerts, is_novel) if not n) / (~is_novel).sum(), 4),
        "labels_assigned_to_unseen_attack": dict(got),
        "anomaly_threshold_used": round(eng.ae_stats["anomaly_ratio"], 2),
        "autoencoder_threshold_sweep": sweep,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--holdout", default="EXFILTRATION")
    ap.add_argument("--flows", type=int, default=15000)
    ap.add_argument("--epochs", type=int, default=5)
    ap.add_argument("--seed", type=int, default=5)
    ap.add_argument("--out", default="artifacts/zero_day_report.json")
    a = ap.parse_args()
    classes = ATTACK_CLASSES[1:] if a.holdout == "all" else [a.holdout]
    res = [run(c, a.flows, a.epochs, a.seed) for c in classes]
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    json.dump(res, open(a.out, "w"), indent=2)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
