"""Draw the research figures as SVG, straight from the saved results. No number is typed here.

    python -m scripts.research_charts [--check]

Standard library only. ``--check`` fails if a saved figure differs from what the results would give.
"""
from __future__ import annotations

import json
import os
import sys
from xml.sax.saxutils import escape

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "research", "figures")
# A colour-blind-safe pair, checked for contrast on this background. Labels and a legend are always
# shown too, so colour is never the only way to tell two bars apart.
SURFACE, INK, MUTED, GRID, COLOURS = "#fcfcfb", "#0b0b0b", "#52514e", "#d8d6cf", ("#2a78d6", "#eb6834")
FONT = "font-family=\"system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif\""


def load(*parts):
    with open(os.path.join(ROOT, "artifacts", "experiments", *parts)) as f:
        return json.load(f)


def pct(v: float) -> str:
    return f"{v * 100:.2f}%" if 0 < v < 0.01 else f"{v * 100:.1f}%".replace(".0%", "%")


def bars(title: str, sub: str, rows: list[tuple[str, list[float]]], series: list[str], top: float | None = None,
         fmt=pct) -> str:
    """Horizontal bars, grouped by row, on one axis that starts at zero."""
    left, width, right, bar, gap, pad = 270, 470, 90, 13, 2, 13
    group = len(series) * (bar + gap) + pad
    lines = sub.split("\n")
    head = 46 + 17 * len(lines) + (26 if len(series) > 1 else 6)
    height = head + group * len(rows) + 12
    top = top or max(max(v) for _, v in rows) or 1
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {left + width + right} {height}" role="img" '
           f'aria-label="{escape(title, {chr(34): "&quot;"})}">',
           f'<rect width="100%" height="100%" fill="{SURFACE}"/>',
           f'<text x="16" y="28" {FONT} font-size="17" font-weight="600" fill="{INK}">{escape(title)}</text>']
    for i, s in enumerate(lines):
        out.append(f'<text x="16" y="{49 + 17 * i}" {FONT} font-size="12.5" fill="{MUTED}">{escape(s)}</text>')
    if len(series) > 1:
        x = left
        for name, colour in zip(series, COLOURS):
            out.append(f'<rect x="{x}" y="{head - 24}" width="12" height="12" rx="2" fill="{colour}"/>'
                       f'<text x="{x + 18}" y="{head - 14}" {FONT} font-size="12.5" fill="{INK}">{escape(name)}</text>')
            x += 42 + 7.2 * len(name)
    for k in range(5):
        x = left + width * k / 4
        out.append(f'<line x1="{x}" x2="{x}" y1="{head - 4}" y2="{height - 12}" stroke="{GRID}"/>')
    for i, (label, values) in enumerate(rows):
        y = head + i * group
        mid = y + (group - pad) / 2 + 4
        out.append(f'<text x="{left - 10}" y="{mid}" text-anchor="end" {FONT} font-size="12.5" fill="{INK}">{escape(label)}</text>')
        for j, v in enumerate(values):
            yy, w = y + j * (bar + gap), max(0.0, width * v / top)
            if w > 0:
                r = min(4.0, w)
                out.append(f'<path d="M{left} {yy}h{w - r:.1f}a{r:.1f} {r:.1f} 0 0 1 {r:.1f} {r:.1f}v{bar - 2 * r:.1f}'
                           f'a{r:.1f} {r:.1f} 0 0 1 -{r:.1f} {r:.1f}h-{w - r:.1f}z" fill="{COLOURS[j]}">'
                           f'<title>{escape(label)}, {escape(series[j])}: {fmt(v)}</title></path>')
            out.append(f'<text x="{left + w + 6:.1f}" y="{yy + 10.5}" {FONT} font-size="11.5" fill="{INK}">{fmt(v)}</text>')
    return "\n".join([*out, "</svg>", ""])


def tool(name: str, held_out) -> str:
    return name.replace("_", " ") + (" (new tool)" if name in held_out else "")


def figures() -> dict[str, str]:
    r1, r2, mix = load("round-1", "results.json"), load("round-2", "results.json"), \
        load("round-1", "exploratory_mixed_sources.json")["mixed_sources"]
    held = set(r2["held_out_tools"])
    order = [*[t for t in sorted(k for k in mix if not k.startswith("normal")) if t not in held], *sorted(held)]
    new, shared = r2["chosen_model"]["test/normal"]["recall_by_tool"], r2["chosen_model"]["test/mixed"]["recall_by_tool"]
    old, lab, real = load("rules", "v1.2.0-lab.json")["lab"], load("rules", "v2-lab.json")["lab"], {}
    for v in ("v1.2.0", "v2"):
        real[v] = [sum(d["times"] for d in c["decisions"] if d["action"] != "MONITOR")
                   for c in load("rules", f"{v}-real.json")["captures"].values()]
    caught_old, caught_new = old["attack_runs_caught"], lab["attack_runs_caught"]

    def people(x):
        return float(len({(b[0], b[2]) for b in x["normal_sources_blocked_or_limited"]}))
    lab_only, names = r1["lab_only_training"], {"logistic_regression": "Logistic regression",
                                                "gradient_boosting": "Gradient boosting", "random_forest": "Random forest"}
    return {
        "1-real-traffic-false-alarms.svg": bars(
            "AI false alarms on real web browsing (CTU-Normal-27)",
            f"Share of {r1['v1_2_0_model']['external_test']['flows']:,} normal flows that were flagged. Lower is better. One 2017 capture.\n"
            "The shipped model was trained on a similar capture, so expect more false alarms on other networks.",
            [("v1.2.0 model", [r1["v1_2_0_model"]["external_test"]["false_positive_rate"]]),
             ("Shipped model", [r2["chosen_model"]["external_test/normal"]["false_positive_rate"]])], ["False alarms"]),
        "2-network-shift.svg": bars(
            "What happens on a network that training did not include",
            "False alarms on CTU-Normal-27 for round 1 models. Lower is better.\n"
            "With lab data alone, more complex models treated most of this real traffic as attacks.",
            [(names[k], [r1["all_models"][k]["external_test_fpr"]["mean"], lab_only[k]["external_test"]["false_positive_rate"]])
             for k in names], ["Trained on lab data and a similar capture", "Trained on lab data only"], top=1.0),
        "3-round-1-shortcut.svg": bars(
            "Round 1: near-perfect scores hid a shortcut",
            "Share of attack flows detected. Higher is better. Round 1 test sessions, from an exploratory check after testing.",
            [(tool(t, held), [mix[t]["flagged_with_separate_addresses"], mix[t]["flagged_when_sharing"]]) for t in order],
            ["Attacker has its own address", "Shares an address with a normal user"], top=1.0),
        "4-round-2-results.svg": bars(
            "Round 2: the shipped model on new sessions",
            "Share of attack flows detected. Higher is better. Eight new lab sessions, so do not compare them directly with round 1.",
            [(tool(t, held), [new[t]["recall"], shared[t]["recall"]]) for t in order],
            ["Attacker has its own address", "Shares an address with a normal user"], top=1.0),
        "5-rules-wrongly-blocked.svg": bars(
            "Normal lab users wrongly blocked or limited by the rules",
            f"Counted once per address in each of {lab['sessions']} lab sessions. Lower is better. Nothing was really blocked during the replay.",
            [("v1.2.0 rules", [people(old)]), ("v2 rules", [people(lab)])], ["Users"], fmt=lambda v: f"{v:,.0f}"),
        "6-rules-real-traffic.svg": bars(
            "Times the rules would have blocked or limited real web browsing",
            "Replaying two public captures, in both inline and API rules. Lower is better. Nothing was really blocked.",
            [("CTU-Normal-20, v1.2.0", [float(real["v1.2.0"][0])]), ("CTU-Normal-20, v2", [float(real["v2"][0])]),
             ("CTU-Normal-27, v1.2.0", [float(real["v1.2.0"][1])]), ("CTU-Normal-27, v2", [float(real["v2"][1])])],
            ["Decisions"], fmt=lambda v: f"{v:,.0f}"),
        "7-rules-attacks-caught.svg": bars(
            "Attack runs that triggered a rule",
            "Share of runs. Higher is better. A run counts if any rule blocked, limited or alerted.\n"
            "v1.2.0 caught some attacks for the same reason that it blocked normal users.",
            [(f"{tool(t, held)}, {caught_new[t]['runs']} runs",
              [caught_old[t]["caught"] / caught_old[t]["runs"], caught_new[t]["caught"] / caught_new[t]["runs"]])
             for t in order if t in caught_new and t in caught_old], ["v1.2.0 rules", "v2 rules"], top=1.0),
    }


def main() -> int:
    figs = figures()
    if "--check" in sys.argv:
        bad = []
        for name, svg in figs.items():
            path = os.path.join(OUT, name)
            if not os.path.exists(path) or open(path).read() != svg:
                bad.append(name)
        print("figures match the saved results" if not bad else f"out of date: {bad}; run python -m scripts.research_charts")
        return 1 if bad else 0
    os.makedirs(OUT, exist_ok=True)
    for name, svg in figs.items():
        with open(os.path.join(OUT, name), "w") as f:
            f.write(svg)
        print(name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
