"""Userspace loader/controller for the CogniSecure XDP fast-path (``xdp/xdp_drop.c``).

Role in the architecture: the control plane (ML ensemble + deterministic protections) decides
*which* source IPs to block; this loader pushes those IPs into the XDP program's BPF map so the
kernel drops them at line rate on the NIC RX path — no per-packet userspace cost. It is the
destination the ``docs/PRODUCTION_READINESS.md`` P0 "line-rate data plane" item points to; NFQUEUE
(``ngfw/dataplane/nfqueue.py``) is the portable stepping stone.

Requirements (Linux): a recent kernel with XDP, and ``bcc`` (``apt install bpfcc-tools
python3-bpfcc``) or a clang/libbpf toolchain. Imports are guarded so importing this module never
breaks on macOS / in CI; :func:`available` reports whether the fast path can actually load.

    from ngfw.dataplane.xdp_loader import XDPEnforcer, available
    if available():
        xdp = XDPEnforcer("eth0"); xdp.attach()
        xdp.block("203.0.113.200"); ...; xdp.stats()
"""
from __future__ import annotations

import ctypes
import os
import socket
import struct

_HERE = os.path.dirname(os.path.abspath(__file__))
XDP_SOURCE = os.path.join(_HERE, "xdp", "xdp_drop.c")

try:  # bcc is Linux-only and optional
    from bcc import BPF  # type: ignore
    _HAVE_BCC = True
except Exception:  # pragma: no cover - exercised only where bcc is absent
    BPF = None  # type: ignore
    _HAVE_BCC = False


def available() -> bool:
    """True only where the XDP fast path can be loaded (Linux + bcc + root)."""
    return _HAVE_BCC and os.name == "posix" and os.geteuid() == 0 and os.path.exists(XDP_SOURCE)


def _ip_to_key(ip: str) -> int:
    """IPv4 string -> 32-bit key in network byte order, matching ip->saddr in the kernel."""
    return struct.unpack("<I", socket.inet_aton(ip))[0]


class XDPEnforcer:
    """Attach the XDP program to an interface and sync the blocklist map from the control plane."""

    def __init__(self, iface: str):
        if not _HAVE_BCC:
            raise RuntimeError("bcc not available: install python3-bpfcc (Linux) to use the XDP fast path")
        self.iface = iface
        self.bpf: "BPF" | None = None
        self._fn = None

    def attach(self, flags: int = 0) -> None:
        self.bpf = BPF(src_file=XDP_SOURCE)
        self._fn = self.bpf.load_func("cognisecure_drop", BPF.XDP)
        self.bpf.attach_xdp(self.iface, self._fn, flags)

    def detach(self) -> None:
        if self.bpf is not None:
            self.bpf.remove_xdp(self.iface, 0)
            self.bpf = None

    # ---- control-plane interface: keep the kernel map in sync with firewall decisions ----
    def block(self, ip: str) -> None:
        m = self.bpf["blocklist"]
        key = ctypes.c_uint32(_ip_to_key(ip))
        val = m.Leaf()  # struct rule_stat zero-initialised
        m[key] = val

    def unblock(self, ip: str) -> None:
        m = self.bpf["blocklist"]
        key = ctypes.c_uint32(_ip_to_key(ip))
        try:
            del m[key]
        except KeyError:
            pass

    def sync(self, blocked_ips) -> None:
        """Make the kernel map exactly match the given set of IPv4 source addresses."""
        want = {_ip_to_key(ip) for ip in blocked_ips}
        m = self.bpf["blocklist"]
        have = {k.value for k in m.keys()}
        for key in want - have:
            m[ctypes.c_uint32(key)] = m.Leaf()
        for key in have - want:
            try:
                del m[ctypes.c_uint32(key)]
            except KeyError:
                pass

    def stats(self) -> dict:
        """Global and per-IP drop counters straight from the kernel maps."""
        counters = self.bpf["counters"]
        total = counters[ctypes.c_uint32(0)].value if 0 in [k.value for k in counters.keys()] else 0
        dropped = counters[ctypes.c_uint32(1)].value if 1 in [k.value for k in counters.keys()] else 0
        per_ip = {}
        m = self.bpf["blocklist"]
        for k, v in m.items():
            ip = socket.inet_ntoa(struct.pack("<I", k.value))
            per_ip[ip] = {"packets": v.packets, "bytes": v.bytes}
        return {"packets_total": total, "packets_dropped": dropped, "blocked": per_ip}


__all__ = ["XDPEnforcer", "available", "XDP_SOURCE"]
