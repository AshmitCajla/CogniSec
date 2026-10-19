# XDP line-rate fast-path (scaffold)

The production ceiling for the userspace data planes (batch pcap tap, NFQUEUE) is throughput:
every packet crosses into userspace. The **XDP** path removes that cost — the firewall's block
decisions are enforced in the kernel on the NIC RX path, before an `sk_buff` is even allocated, at
multi-Gbps / millions of pps. This directory is a **working scaffold** of that path, not a
finished line-rate product; it is the destination `docs/PRODUCTION_READINESS.md` P0 #2 points to.

## Architecture (control plane vs. data plane)

```
   ML ensemble + deterministic protections        ← CONTROL PLANE (decides WHAT to block)
                 │  blocked src IPs
                 ▼
   ngfw/dataplane/xdp_loader.py  ──writes──►  BPF map "blocklist"
                                                   │
   NIC RX ─► XDP program (xdp/xdp_drop.c) ─────────┘   ← DATA PLANE (enforces per packet, in kernel)
              │                                            XDP_DROP on match, XDP_PASS otherwise
              ▼ (allowed packets continue up the stack)
```

The slow, smart part (scoring a flow) runs exactly once per source; the fast, dumb part (drop this
IP) runs per packet in the kernel. Same split as a hardware firewall's control/forwarding planes.

## What's implemented

- `xdp/xdp_drop.c` — XDP program: parse Ethernet/IPv4, look up the source IP in an **LRU hash map**
  (so a spoofed-source flood can't exhaust kernel memory), `XDP_DROP` on hit with per-IP and global
  packet/byte counters, `XDP_PASS` otherwise.
- `xdp_loader.py` — attaches the program to an interface and keeps the `blocklist` map in sync with
  the firewall's decisions (`block` / `unblock` / `sync`), and reads back kernel drop stats. Imports
  are guarded; `available()` is `True` only on Linux with `bcc` and root.

## Try it (Linux, root)

```bash
sudo apt install -y python3-bpfcc clang llvm        # bcc toolchain
sudo python3 - <<'PY'
from ngfw.dataplane.xdp_loader import XDPEnforcer, available
assert available(), "need Linux + bcc + root"
x = XDPEnforcer("eth0"); x.attach()
x.block("203.0.113.200")          # the firewall would call this on a verdict
print(x.stats())                  # {'packets_total':..., 'packets_dropped':..., 'blocked': {...}}
# x.detach()
PY
```

Wire it to the live firewall by calling `sync(blocked_ips)` whenever the enforcer's rule set
changes (e.g. from the pipeline's post-verdict hook), instead of (or alongside) installing nft
rules.

## Remaining for production (honest)

- IPv6 and 5-tuple keys (port/proto), not just source IPv4.
- Per-rule TTL in-kernel (timestamp value + a cleanup task) to mirror nft rule expiry.
- `XDP_TX`/`bpf_redirect` for a true bump-in-the-wire gateway (forward the good, drop the bad).
- A libbpf/CO-RE build (portable `.o` + skeleton) so it loads without bcc at runtime, and driver
  (native) XDP attach for best performance vs. the generic/SKB mode.
- Load/soak testing at target line rate.
