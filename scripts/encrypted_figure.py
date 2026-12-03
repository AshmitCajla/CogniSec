"""Draw the encrypted-traffic figure from artifacts/experiments/encrypted/results.json. No number is typed here.

    python3 scripts/encrypted_figure.py OUT.png

Left: share of each attack tool's flows flagged by any detector (test sessions, own addresses), with
Wilson 95% intervals. Right: share of normal encrypted flows flagged, with Wilson 95% intervals.
"""
import json
import os
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SURFACE, INK, MUTED, GRID, BLUE, ORANGE = "#fcfcfb", "#0b0b0b", "#52514e", "#d8d6cf", "#2a78d6", "#eb6834"


def pct(v: float) -> str:
    return f"{v * 100:.2f}%" if 0 < v < 0.01 else f"{v * 100:.1f}%"


def main() -> None:
    with open(os.path.join(ROOT, "artifacts", "experiments", "encrypted", "results.json")) as f:
        r = json.load(f)
    tools = r["lab_test_separate"]["detection"]["tools"]
    names = sorted(tools, key=lambda t: (tools[t]["label"], t))
    fa = [("Lab test sessions", r["lab_test_separate"]["false_alarms"]["combined"],
           r["lab_test_separate"]["false_alarms"]["normal_flows"]),
          ("CTU-Normal-27", r["ctu27"]["network_baseline"]["combined"], r["ctu27"]["network_baseline"]["normal_flows"]),
          ("CTU-Normal-27, after warm-up", r["ctu27"]["with_warmup"]["combined"], r["ctu27"]["with_warmup"]["normal_flows"])]

    plt.rcParams.update({"font.family": "sans-serif", "font.size": 10, "text.color": INK, "axes.labelcolor": INK,
                         "xtick.color": MUTED, "ytick.color": INK})
    fig, (a, b) = plt.subplots(1, 2, figsize=(11.5, 4.6), gridspec_kw={"width_ratios": [1.25, 1]}, facecolor=SURFACE)
    for ax in (a, b):
        ax.set_facecolor(SURFACE)
        for s in ("top", "right", "left"):
            ax.spines[s].set_visible(False)
        ax.spines["bottom"].set_color(GRID)
        ax.grid(axis="x", color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
        ax.tick_params(axis="y", length=0)

    y = list(range(len(names)))[::-1]
    rec = [tools[t]["combined"] for t in names]
    lo = [v - tools[t]["combined_ci95"][0] for t, v in zip(names, rec)]
    hi = [tools[t]["combined_ci95"][1] - v for t, v in zip(names, rec)]
    a.barh(y, rec, height=0.55, color=BLUE)
    a.errorbar(rec, y, xerr=[lo, hi], fmt="none", ecolor=INK, elinewidth=1, capsize=3)
    a.set_yticks(y, [f"{t}  ({tools[t]['label'][4:]})" for t in names])
    for yy, v, t in zip(y, rec, names):
        a.text(min(v + 0.03, 1.0) if v < 0.9 else v - 0.03, yy + 0.3, f"{pct(v)} of {tools[t]['flows']}",
               va="center", ha="left" if v < 0.9 else "right", fontsize=9, color=MUTED)
    a.set_xlim(0, 1.05)
    a.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    d = r["lab_test_separate"]["detection"]
    a.set_title(f"Attack flows flagged (mean over tools {pct(d['recall_macro_over_tools'])}; "
                f"runs caught {d['runs_caught']})", loc="left", fontsize=11, fontweight="bold")

    yb = list(range(len(fa)))[::-1]
    v = [c["fpr"] for _, c, _ in fa]
    b.barh(yb, v, height=0.5, color=ORANGE)
    b.errorbar(v, yb, xerr=[[x - c["ci95"][0] for x, (_, c, _) in zip(v, fa)],
                            [c["ci95"][1] - x for x, (_, c, _) in zip(v, fa)]],
               fmt="none", ecolor=INK, elinewidth=1, capsize=3)
    b.set_yticks(yb, [n for n, _, _ in fa])
    top = max(c["ci95"][1] for _, c, _ in fa) * 1.35 or 0.01
    b.set_xlim(0, top)
    for yy, (n, c, total) in zip(yb, fa):
        b.text(c["ci95"][1] + top * 0.02, yy + 0.28, f"{pct(c['fpr'])}  ({c['flagged']} of {total})", va="center",
               fontsize=9, color=MUTED)
    b.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0, decimals=1))
    b.set_title("Normal encrypted flows flagged (false alarms)", loc="left", fontsize=11, fontweight="bold")
    h = r["headline"]["separate/lab_test+ctu27"]
    fig.text(0.01, 0.015, "TLS and QUIC metadata only, no decryption. Bars: any of four detectors (fingerprint, "
             "beacon, volume, anomaly model); lines: Wilson 95% intervals.\nPrecision if 1 flow in 1,000 were an "
             f"attack (lab test + CTU-27 false alarms): {pct(h['precision_at_1_in_1000_macro'] or 0)}. "
             "Lab: 8 test sessions, 7 tools never used to fit anything.", fontsize=8.5, color=MUTED)
    fig.tight_layout(rect=(0, 0.07, 1, 1))
    fig.savefig(sys.argv[1], dpi=200, facecolor=SURFACE)


if __name__ == "__main__":
    main()
