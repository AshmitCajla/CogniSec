"""Shared IP helpers, so every component agrees on what "internal" means."""
from __future__ import annotations

import ipaddress

# Explicit ranges: ipaddress.is_private also covers documentation and reserved blocks.
INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]


def is_internal(ip) -> bool:
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    a = getattr(a, "ipv4_mapped", None) or a
    return any(a in n for n in INTERNAL_NETS)
