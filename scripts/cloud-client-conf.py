#!/usr/bin/env python3
"""Make a variant of a WireGuard client file for the cloud gateway, without printing any key.

    scripts/cloud-client-conf.py ~/CogniSecure-cloud/cognisecure-mac.conf --port 443 \
        --exclude 160.79.104.0/23 --exclude-endpoint -o ~/CogniSecure-cloud/cs-gw2.conf

  --port N             connect to the gateway on UDP N instead (the gateway also accepts 443 and 53,
                       for networks that block 51820)
  --exclude CIDR       keep this IPv4 range out of the tunnel (repeatable). For example Anthropic's
                       160.79.104.0/23 when the gateway is in a region where Claude is not available.
  --exclude-endpoint   keep the gateway's own address out of the tunnel. Needed with --exclude on
                       macOS, or the tunnel's own packets are routed into it.
  --lab-only           route only the gateway (10.66.0.1/32) and the lab (10.88.0.0/24) through the
                       tunnel, and drop the DNS line, so the Mac keeps its own (or no) internet. Used
                       for the offline gateway on this Mac (docs/demo/OFFLINE_DEMO_RUNBOOK.md).

The result still sends every other IPv4 address through the gateway. It is written with mode 600.
"""
import argparse
import ipaddress
import os
import re
import sys


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("src")
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument("--port", type=int)
    ap.add_argument("--exclude", action="append", default=[])
    ap.add_argument("--exclude-endpoint", action="store_true")
    ap.add_argument("--lab-only", action="store_true")
    a = ap.parse_args()
    text = open(os.path.expanduser(a.src)).read()
    m = re.search(r"^Endpoint\s*=\s*([0-9.]+):(\d+)\s*$", text, re.M)
    if not m:
        sys.exit("no 'Endpoint = <IPv4>:<port>' line in the source file")
    host = m.group(1)
    if a.port:
        text = text[:m.start()] + f"Endpoint = {host}:{a.port}" + text[m.end():]
    if a.lab_only and (a.exclude or a.exclude_endpoint):
        sys.exit("--lab-only cannot be combined with --exclude")
    if a.lab_only:
        text, k = re.subn(r"^AllowedIPs\s*=.*$", "AllowedIPs = 10.66.0.1/32, 10.88.0.0/24", text, flags=re.M)
        if k != 1:
            sys.exit("expected exactly one AllowedIPs line")
        text = re.sub(r"^DNS\s*=.*\n", "", text, flags=re.M)
        text = re.sub(r"Full IPv4 tunnel\.", "Lab only: the gateway and 10.88.0.0/24.", text)
    excl = [ipaddress.ip_network(c, strict=False) for c in a.exclude]
    if a.exclude_endpoint:
        excl.append(ipaddress.ip_network(f"{host}/32"))
    if excl:
        nets = [ipaddress.ip_network("0.0.0.0/0")]
        for e in excl:
            nets = [x for n in nets for x in (n.address_exclude(e) if e.subnet_of(n) else [n])]
        allowed = ", ".join(str(n) for n in sorted(nets))
        text, k = re.subn(r"^AllowedIPs\s*=.*$", f"AllowedIPs = {allowed}", text, flags=re.M)
        if k != 1:
            sys.exit("expected exactly one AllowedIPs line")
    out = os.path.expanduser(a.out)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(out, 0o600)
    print(f"wrote {out} (mode 600): endpoint port {a.port or m.group(2)}, "
          + ("lab only (10.66.0.1/32, 10.88.0.0/24)" if a.lab_only else
           'all IPv4' if not excl else f'all IPv4 except {len(excl)} range(s)') + " through the gateway")
    return 0


if __name__ == "__main__":
    sys.exit(main())
