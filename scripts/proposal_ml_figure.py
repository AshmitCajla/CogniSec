"""Draw fig_benchmarks.png from artifacts/experiments/proposal-ml/*/results.json (no numbers are typed in).

    python -m scripts.proposal_ml_figure --out ~/Desktop/Capstone/Submission_Drafts/figures/fig_benchmarks.png
"""
from __future__ import annotations

import argparse
import json
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

BASE = "artifacts/experiments/proposal-ml"


def bench(name):
    p = os.path.join(BASE, name, "results.json")
    if not os.path.exists(p):
        return None
    r = json.load(open(p))["by_seed"]["0"]["results"]
    return {m: (r[m]["accuracy_binary"], r[m]["false_positive_rate"]) for m in ("ensemble", "gradient_boosting")}


def round4():
    p = os.path.join(BASE, "round-4-ensemble", "results.json")
    if not os.path.exists(p):
        return None
    r = json.load(open(p))
    out = {m: r["by_seed"]["0"]["models"][m]["summary"]["test/normal"] for m in ("ensemble", "gradient_boosting")}
    out["shipped"] = r["shipped_model"]["summary"]["test/normal"]
    return {m: (v["accuracy"], v["false_positive_rate"]) for m, v in out.items()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    groups = [(lbl, d) for lbl, d in (("UNSW-NB15\n(official split)", bench("unsw-nb15")),
                                      ("CIC-IDS2017\n(block split)", bench("cic-ids2017")),
                                      ("CogniSecure round 4\n(new sessions)", round4())) if d]
    colors = {"ensemble": "#3B6FB6", "gradient_boosting": "#D98C2B", "shipped": "#5A9E6F"}
    names = {"ensemble": "Five-model ensemble", "gradient_boosting": "Gradient boosting", "shipped": "Shipped model"}
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.2))
    for ax, k, title, target in ((axes[0], 0, "Accuracy (attack vs normal)", 0.95),
                                 (axes[1], 1, "False positive rate", 0.02)):
        for gi, (lbl, d) in enumerate(groups):
            ms = list(d)
            for mi, m in enumerate(ms):
                x = gi + (mi - (len(ms) - 1) / 2) * 0.26
                v = d[m][k]
                ax.bar(x, v, 0.24, color=colors[m], label=names[m] if gi == len(groups) - 1 or m not in groups[-1][1] else None)
                ax.text(x, v, f"{v:.1%}" if k == 0 else f"{v:.2%}", ha="center", va="bottom", fontsize=7)
        ax.axhline(target, color="#B03A2E", ls="--", lw=1)
        ax.text(-0.45 if k == 0 else len(groups) - 0.5, target, f"proposal target {'≥' if k == 0 else '<'} {target:.0%}",
                color="#B03A2E", fontsize=8, ha="left" if k == 0 else "right", va="bottom")
        ax.set_xticks(range(len(groups)), [g[0] for g in groups], fontsize=8)
        ax.set_title(title, fontsize=10)
        ax.spines[["top", "right"]].set_visible(False)
        if k == 0:
            ax.set_ylim(0.5, 1.02)
    h, lab = axes[0].get_legend_handles_labels()
    seen = dict(zip(lab, h))
    fig.legend(seen.values(), seen.keys(), loc="lower center", ncol=3, frameon=False, fontsize=8)
    fig.suptitle("Benchmarks on public CSV features, and CogniSecure's own flow features (seed 0). Public sets: most likely "
                 "class; round 4: calibrated alert threshold, own-address view", fontsize=9)
    fig.tight_layout(rect=(0, 0.07, 1, 0.95))
    os.makedirs(os.path.dirname(os.path.expanduser(a.out)), exist_ok=True)
    fig.savefig(os.path.expanduser(a.out), dpi=200)
    print("saved", a.out)


if __name__ == "__main__":
    main()
