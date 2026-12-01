"""List every component in the image and the console, with its version and declared licence.

    python3 scripts/inventory.py IMAGE            print a summary and rewrite THIRD_PARTY_NOTICES.md
    python3 scripts/inventory.py IMAGE --check    fail if a Python package under the GPL family is in the image

This reports what each package says about itself. It is **not legal advice** and clears nothing.
Uses only the standard library. Needs Docker. The image has no network while it is read.
"""
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COPYLEFT = re.compile(r"\b(A?GPL|GNU (Affero )?General Public)", re.I)
LESSER = re.compile(r"LGPL|Lesser General Public", re.I)

IN_IMAGE = r"""
import glob, importlib.metadata as m, json, os, re, subprocess
py = {}
for d in m.distributions():
    md = d.metadata
    lic = md.get('License-Expression') or '; '.join(c.split(' :: ')[-1] for c in md.get_all('Classifier') or []
                                                    if c.startswith('License ::')) or (md.get('License') or '').split('\n')[0]
    py[md['Name']] = [d.version, lic.strip()[:120] or 'not stated']
deb = {}
rows = subprocess.run(['dpkg-query', '-W', '-f', '${Package}\t${Version}\t${source:Package}\n'], capture_output=True,
                      text=True, check=True).stdout.splitlines()
for r in rows:
    name, version, source = r.split('\t')
    path, found = f'/usr/share/doc/{name}/copyright', set()
    if os.path.exists(path):
        text = open(path, errors='replace').read()
        found = {x.strip() for x in re.findall(r'^License: *(.+)$', text, re.M)}
        if not found:
            found = {x for x in ('GPL', 'LGPL', 'BSD', 'MIT', 'Apache') if re.search(rf'\b{x}\b', text)} or {'see its copyright file'}
            found = {f'mentions {x}' if not x.startswith('see') else x for x in found}
    else:
        found = {'no copyright file in the image'}
    deb[name] = [version, '; '.join(sorted(found))[:200]]
print(json.dumps({'python': py, 'debian': deb}))
"""


def collect(image: str) -> dict:
    r = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "--entrypoint", "python", image, "-"],
                       input=IN_IMAGE, capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"the image could not be read: {r.stderr[-500:]}")
    data = json.loads(r.stdout)
    with open(os.path.join(ROOT, "dashboard", "package-lock.json")) as f:
        lock = json.load(f)["packages"]
    # only what is built into the console. Build tools are not distributed
    data["console"] = {k.split("node_modules/")[-1]: [v["version"], v.get("license", "not stated")]
                       for k, v in lock.items() if k and not v.get("dev")}
    return data


def copyleft(rows: dict) -> dict:
    return {k: v[1] for k, v in rows.items() if COPYLEFT.search(v[1]) and not (LESSER.search(v[1]) and not
            COPYLEFT.search(LESSER.sub("", v[1])))}


def table(rows: dict) -> str:
    return "| Package | Version | Licence |\n|---|---|---|\n" + "".join(
        f"| {k} | {v} | {lic.replace('|', '/')} |\n" for k, (v, lic) in sorted(rows.items(), key=lambda x: x[0].lower()))


def main() -> int:
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    image, d = sys.argv[1], None
    d = collect(image)
    if min(len(d["python"]), len(d["debian"]), len(d["console"])) < 5:
        sys.exit("the inventory is too small to be real")
    bad = copyleft(d["python"])
    print(f"{len(d['python'])} Python, {len(d['debian'])} Debian and {len(d['console'])} console packages")
    print(f"Python packages under the GPL family: {bad or 'none'}")
    print(f"Debian packages that mention the GPL family: {len(copyleft(d['debian']))}")
    if "--check" in sys.argv:
        if bad or "scapy" in {k.lower() for k in d["python"]}:
            print("FAIL  a Python package in the image is under the GPL family")
            return 1
        print("PASS  no Python package in the image declares a GPL-family licence")
        return 0
    from_version = re.search(r'__version__ = "([^"]+)"', open(os.path.join(ROOT, "ngfw", "__init__.py")).read())
    assert from_version
    with open(os.path.join(ROOT, "THIRD_PARTY_NOTICES.md"), "w") as f:
        f.write(f"""# Third-party notices

CogniSecure {from_version.group(1)} includes these components, under their own licences. `scripts/inventory.py` made this list
from what each package says about itself, so it can be incomplete or wrong. It is **not legal advice**, and it
does not clear anything for distribution. Each package's full licence text ships with the package, or is in its
source.

## Before you distribute this

- **The project itself has no licence.** Only its owner can choose one. Until then, others have no clear
  permission to use, change or share it. **Distribution is BLOCKED.**
- **Scapy (GPL-2.0-only) is no longer in the product or the image.** 2.0.0-rc1 and earlier import it and
  include it in their images. Anyone sharing those versions needs legal advice about them. Scapy is
  still a **development and test tool** (`requirements.txt`, `tests/`). The test code imports it, and the
  source ZIP includes that test code but not Scapy itself. **Ask a lawyer whether that affects your choice of licence.**
- **The image contains Debian programs under the GPL and LGPL** ({len(copyleft(d['debian']))} packages mention the GPL family; see below). They are
  separate programs, but sharing the image can bring obligations, such as offering their source code. Ask a
  lawyer.
- Datasets, recordings and the demo model have their own terms. See
  [DATASET_METHODOLOGY](docs/DATASET_METHODOLOGY.md).

## Python packages in the image ({len(d['python'])})

{table(d['python'])}
## Packages built into the web console ({len(d['console'])})

{table(d['console'])}
## Debian packages in the image ({len(d['debian'])})

Licences come from each package's copyright file. Where that file is not in a standard format, the list
only shows which licences it mentions.

{table(d['debian'])}""")
    print("wrote THIRD_PARTY_NOTICES.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
