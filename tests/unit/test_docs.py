"""Documentation must match the product."""
import glob
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DOCS = [p for p in glob.glob(os.path.join(ROOT, "docs", "*.md")) + [os.path.join(ROOT, "README.md")]
        if os.path.basename(p) not in ("ENGINEERING_AUDIT.md", "V1_2_0_DELIVERY_REPORT.md")]   # describe old versions (removed)


def text(*parts):
    with open(os.path.join(ROOT, *parts)) as f:
        return f.read()


def test_every_setting_in_the_code_is_documented():
    used = set()
    for p in glob.glob(os.path.join(ROOT, "ngfw", "**", "*.py"), recursive=True):
        used |= set(re.findall(r"""(?:getenv\(|environ\.get\(|environ\[|\be\.get\()\s*["']([A-Z][A-Z0-9_]{3,})["']""",
                               text(os.path.relpath(p, ROOT))))
    from ngfw.firewall.protections import ProtectionConfig
    used |= {f"NGFW_PROT_{n.upper()}" for n in ProtectionConfig.__dataclass_fields__
             if isinstance(getattr(ProtectionConfig(), n), (int, float)) and n != "enabled"}
    used |= {"NGFW_ALLOWLIST_IPS", "NGFW_PROTECTED_CIDRS", "FORWARDED_ALLOW_IPS"}
    documented = set(re.findall(r"^\| `([A-Z0-9_]+)`", text("docs", "CONFIGURATION.md"), re.M))
    assert len(used) > 60 and used - documented == set()


def _anchor(heading):
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


@pytest.mark.parametrize("path", DOCS, ids=os.path.basename)
def test_links_and_anchors_work(path):
    with open(path) as f:
        body = f.read()
    for target in re.findall(r"\]\((?!https?://)([^)\s]+)\)", body):
        file, _, anchor = target.partition("#")
        dest = os.path.normpath(os.path.join(os.path.dirname(path), file)) if file else path
        assert os.path.exists(dest), f"broken link: {target}"
        if anchor and dest.endswith(".md"):
            with open(dest) as f:
                assert anchor in {_anchor(h) for h in re.findall(r"^#+ (.+)$", f.read(), re.M)}, f"no heading: {target}"


def test_documented_commands_and_files_exist():
    from ngfw import cli
    targets = set(re.findall(r"^([a-z0-9-]+):", text("Makefile"), re.M))
    with pytest.raises(SystemExit):
        cli.main(["no-such-command"])
    commands = set(re.findall(r'command\("([a-z-]+)"', text("ngfw", "cli.py")))
    for p in DOCS:
        with open(p) as f:
            body = f.read()
        name = os.path.basename(p)
        # only commands: inline code, or lines in a code block
        for t in re.findall(r"(?:`|^|&& )make ([a-z0-9-]+)", body, re.M):
            assert t in targets, f"{name}: make {t}"
        for c in re.findall(r"ngfw\.cli ([a-z][a-z-]+)", body):
            assert c in commands, f"{name}: {c}"
        for c in re.findall(r"docker compose -f ([\w./-]+\.yml)", body):
            assert os.path.exists(os.path.join(ROOT, c)), f"{name}: {c}"
        for m in re.findall(r"python -m ((?:ngfw|scripts)\.[\w.]+)", body):
            assert os.path.exists(os.path.join(ROOT, *m.rstrip(".").split(".")) + ".py"), f"{name}: {m}"


def test_versions_agree():
    import json

    from ngfw import __version__ as v
    assert json.loads(text("dashboard", "package.json"))["version"] == v
    assert re.search(rf"^version: {v}$", text("deploy", "helm", "cognisecure", "Chart.yaml"), re.M)
    for f in ("docker-compose.yml", "docker-compose.prod.yml", "docker-compose.gateway.yml", "Makefile"):
        assert f"cognisecure/ngfw:{v}" in text(f), f


def test_docs_state_the_key_limitations():
    readme = text("README.md")
    for must in ("cannot block anything on their own", "Slowloris", "0.008%", "other networks", "62.6%", "49.1%", "not for staging or production"):
        assert must in readme, must
    for p in DOCS:
        with open(p) as f:
            assert "provably evasion" not in f.read().lower(), p


def results(*parts):
    import json
    return json.loads(text("artifacts", "experiments", *parts))


def test_ai_numbers_in_the_docs_match_the_saved_results():
    r1, r2, ai, exp = results("round-1", "results.json"), results("round-2", "results.json"), \
        text("docs", "AI_MODEL_VALIDATION.md"), text("docs", "AI_EXPERIMENTS.md")
    c, all_ = r2["chosen_model"], r1["all_models"]

    def pct(v, d=1):
        return f"{v * 100:.{d}f}%"
    assert r2["saved_model"] in ai and r1["dataset_id"] in exp and r2["dataset_id"] in exp
    for view in ("normal", "mixed", "cold"):
        x = c[f"test/{view}"]
        line = (f"{pct(x['mean_tool_recall_known'])} | **{pct(x['mean_tool_recall_held_out'])}**",
                pct(x["false_positive_rate"], 2))
        assert line[0] in ai and line[1] in ai, (view, line)
    ext = c["external_test/normal"]
    assert f"**{ext['fp']} flows ({pct(ext['false_positive_rate'], 3)})**" in ai and f"{ext['flows']:,}" in ai
    for tool in ("slowloris", "ssh_client_bruteforce"):
        assert c["test/mixed"]["recall_by_tool"][tool]["recall"] == 0       # if this improves, update the docs
    old = r1["v1_2_0_model"]
    for k in ("test", "external_test", "ctu_normal_20"):
        assert pct(old[k]["false_positive_rate"]) in exp, k
    for name in ("gradient_boosting", "random_forest"):
        assert pct(r1["lab_only_training"][name]["external_test"]["false_positive_rate"]) in ai, name
    for label, name in (("Logistic regression", "logistic_regression"), ("MLP", "mlp"), ("LSTM", "lstm"), ("CNN", "cnn"),
                        ("Random forest", "random_forest"), ("Gradient boosting", "gradient_boosting"),
                        ("Five-part deep ensemble", "ensemble"), ("Graph network", "gnn"),
                        ("Transformer", "transformer"), ("Autoencoder", "autoencoder")):
        m = all_[name]
        row = (f"| {label} | {pct(m['known_tool_recall']['mean']).replace('100.0', '100')} | "
               f"{pct(m['held_out_tool_recall']['mean'])} | {pct(m['test_fpr']['mean'], 2)} | "
               f"{pct(m['external_test_fpr']['mean'], 2)} |")
        assert row in exp, row


def test_rule_numbers_in_the_docs_match_the_saved_replays():
    exp = text("docs", "AI_EXPERIMENTS.md")
    for v in ("v1.2.0", "v2"):
        lab, real = results("rules", f"{v}-lab.json")["lab"], results("rules", f"{v}-real.json")["captures"]
        runs = lab["attack_runs_caught"].values()
        assert f"{sum(x['caught'] for x in runs)} of {sum(x['runs'] for x in runs)}" in exp
        users = len({(b[0], b[2]) for b in lab["normal_sources_blocked_or_limited"]})
        decisions = sum(d["times"] for c in real.values() for d in c["decisions"] if d["action"] != "MONITOR")
        assert f"**{users}**" in exp and f"**{decisions:,}**" in exp, v
        assert f"{sum(c['packets'] for c in real.values()):,}" in exp


def test_round_3_numbers_in_the_docs_match_the_saved_results():
    r3, ai, exp = results("round-3", "results.json"), text("docs", "AI_MODEL_VALIDATION.md"), text("docs", "AI_EXPERIMENTS.md")

    def pct(v, d=1):
        return f"{v * 100:.{d}f}%"
    old, new = r3["current_model"]["results"], r3["chosen_model"]["results"]
    assert r3["current_model"]["version"] in ai and r3["candidate_model"] in ai and r3["dataset_id"] in exp
    assert r3["replacement_rule"]["replace"] is False and len([v for v in r3["replacement_rule"]["checks"].values() if not v]) == 2
    for model in (old, new):
        for view in ("normal", "mixed", "cold"):
            x = model[f"test/{view}"]
            assert (f"| {pct(x['mean_tool_recall_known'])} | **{pct(x['mean_tool_recall_held_out'])}** | "
                    f"{pct(x['false_positive_rate'], 2)} |") in ai, view
    for tool, name in (("nmap_fin", "nmap FIN scan"), ("nc_scan", "netcat scan"), ("curl_http_flood", "curl HTTP flood"),
                       ("paramiko_bruteforce", "Paramiko SSH brute force"), ("py_slow_post", "**Slow POST**"),
                       ("dns_tunnel_b64", "**base64 DNS tunnel**"), ("nping_udp_flood", "**nping UDP flood**")):
        a, b = (m["test/mixed"]["recall_by_tool"][tool] for m in (old, new))
        row = f"| {name} | {a['flows']:,} | {pct(a['recall'])} | {pct(b['recall'])} |"
        assert row in ai.replace("**0.0%**", "0.0%"), row
    for view in ("normal", "mixed", "cold"):
        assert pct(old[f"test/{view}"]["precision_at_prevalence"]["0.001"]) in ai
        assert pct(old[f"test/{view}"]["ece"]) in ai
    for label, name in (("Logistic regression", "logistic_regression"), ("**Gradient boosting (chosen)**", "gradient_boosting"),
                        ("Random forest", "random_forest")):
        x = r3["selection"]["scores"][name]["by_seed"][0]
        assert f"| {label} | {pct(x['known'])} | {pct(x['new'])} | {x['score']:.3f} |" in exp.replace("**71.2%**", "71.2%").replace(
            "**0.830**", "0.830"), name
    ext = new["external_test/normal"]
    assert f"{ext['fp']} flows ({pct(ext['false_positive_rate'], 3)})" in ai
    assert pct(old["test/mixed"]["mean_tool_recall_held_out"]) in text("README.md")


def test_rc2_replay_and_parser_numbers_match_the_saved_results():
    exp = text("docs", "AI_EXPERIMENTS.md")
    for name, sessions in (("lab", 36), ("r3", 10)):
        lab = results("rules", f"v2.0.0-rc2-{name}.json")["lab"]
        runs = lab["attack_runs_caught"]
        assert lab["sessions"] == sessions and not lab["normal_sources_blocked_or_limited"] + lab["normal_sources_alerted_only"]
        assert f"**{sum(x['caught'] for x in runs.values())} of {sum(x['runs'] for x in runs.values())}**" in exp
        if name == "r3":
            for tool, label in (("py_slow_post", "Slow POST"), ("nping_udp_flood", "nping UDP flood"), ("nc_scan", "netcat scan"),
                                ("curl_http_flood", "curl HTTP flood"), ("hydra_ssh", "hydra"), ("nmap_fin", "nmap FIN")):
                assert f"{label} {runs[tool]['caught']} of {runs[tool]['runs']}" in exp, tool
    real = results("rules", "v2.0.0-rc2-real.json")["captures"]
    assert not [d for c in real.values() for d in c["decisions"]] and f"{sum(c['packets'] for c in real.values()):,}" in exp
    a, b = results("parser", "parser-real.json"), results("parser", "parser-lab.json")
    assert a["different"] == b["different"] == 0 and f"**{a['packets'] + b['packets']:,} recorded packets**" in exp


def test_research_figures_match_the_saved_results():
    import subprocess
    import sys
    r = subprocess.run([sys.executable, "-m", "scripts.research_charts", "--check"], cwd=ROOT, capture_output=True,
                       text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    assert r.returncode == 0, r.stdout + r.stderr


def test_api_reference_is_current():
    import subprocess
    import sys
    r = subprocess.run([sys.executable, "-W", "ignore", "-m", "scripts.gen_docs", "--check"], cwd=ROOT,
                       capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    assert r.returncode == 0, r.stdout + r.stderr
