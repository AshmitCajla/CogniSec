"""Documentation must match the product."""
import glob
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DOCS = [p for p in glob.glob(os.path.join(ROOT, "docs", "*.md")) + [os.path.join(ROOT, "README.md")]
        if os.path.basename(p) not in ("ENGINEERING_AUDIT.md",)]      # describes the old version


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
    assert "50 of 50" in readme and "cannot block anything on their own" in readme
    for p in DOCS:
        with open(p) as f:
            assert "provably evasion" not in f.read().lower(), p


def test_api_reference_is_current():
    import subprocess
    import sys
    r = subprocess.run([sys.executable, "-W", "ignore", "-m", "scripts.gen_docs", "--check"], cwd=ROOT,
                       capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    assert r.returncode == 0, r.stdout + r.stderr
