"""nftables backend: atomic, verified, limited to the ``inet cognisecure`` table.

The backend never edits individual kernel rules. It renders the *complete* desired state of the
chains it owns and submits it with ``nft -f -``, which the kernel applies as one transaction:
either every rule is installed or nothing changes. It then reads the chains back. That single
path covers add, remove, expiry, restart recovery and drift repair, and cannot leave duplicates.

Safety properties:

* Arguments are never built from free text. Rules are validated by :class:`Rule` first, and the
  only strings rendered are parsed IP networks, integers and generated rule ids.
* Only our own table is touched, so rules owned by the administrator or Docker are preserved.
* Management networks and loopback are accepted first in our chains, so no CogniSecure rule can
  lock the operator out. ``accept`` here does not override a drop in somebody else's table.
* Chain policy is ``accept``: with no rules loaded, this table drops nothing.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from collections import Counter
from typing import Iterable

TABLE = "inet cognisecure"
PRIORITY = -10
# Evaluation order in the kernel. nftables stops at the first terminal verdict, so most severe
# first gives the same answer as Enforcer.check().
SEVERITY_ORDER = ("ISOLATE", "BLOCK", "RATE_LIMIT", "MONITOR", "ALLOW")
VERDICTS = {
    "ISOLATE": "counter drop",
    "BLOCK": "counter drop",
    "RATE_LIMIT": "limit rate over {rate}/second counter drop",
    "MONITOR": 'limit rate 10/second counter log prefix "cs-mon "',
    "ALLOW": "counter accept",
}


class EnforcementError(RuntimeError):
    """The kernel did not end up in the state we asked for."""


def _addr(direction: str, net) -> str:
    return f"{'ip6' if net.version == 6 else 'ip'} {direction} {net}"


class NftablesBackend:
    TABLE = TABLE

    def __init__(self, execute: bool = False, mode: str = "forward", mgmt_nets: Iterable = (),
                 rate_limit_pps: int = 50, antispoof: str = "off"):
        if antispoof not in ("off", "monitor", "drop"):
            raise ValueError(f"NGFW_ANTISPOOF must be off, monitor or drop, not {antispoof!r}")
        self.antispoof = antispoof
        if mode not in ("forward", "host"):
            raise ValueError(f"firewall mode must be 'forward' or 'host', not {mode!r}")
        self.execute = execute
        self.mode = mode
        self.chains = ["input", "output"] if mode == "host" else ["forward"]
        self.mgmt_nets = list(mgmt_nets)
        self.rate_limit_pps = int(rate_limit_pps)
        self.last_script = ""
        self._applied_script: str | None = None
        self._totals: Counter = Counter()           # counters from rules replaced by earlier syncs
        self._fingerprint: str | None = None

    # ---------------------------------------------------------------- rendering (pure)
    def _matches(self, r, chain: str) -> list[str]:
        """Match expressions for rule ``r`` in ``chain`` (empty when it does not belong there)."""
        src, dst = r.src_net, r.dst_net
        if r.action == "ISOLATE":
            if chain == "input":
                return [_addr("saddr", src)]
            if chain == "output":
                return [_addr("daddr", src)]
            return [_addr("saddr", src), _addr("daddr", src)]
        # Host mode: a source match belongs on input. A destination-only match (for example a C2
        # peer) must also be on output, because that is the direction this machine connects in.
        if chain == "output" and src is not None:
            return []
        parts = []
        if src is not None:
            parts.append(_addr("saddr", src))
        if dst is not None:
            parts.append(_addr("daddr", dst))
        if r.dst_port is not None:
            proto = r.proto if r.proto in ("tcp", "udp") else "{ tcp, udp }"
            parts.append(f"meta l4proto {proto} th dport {r.dst_port}")
        elif r.proto == "icmp":
            parts.append("meta l4proto { icmp, ipv6-icmp }")
        elif r.proto:
            parts.append(f"meta l4proto {r.proto}")
        return [" ".join(parts)]

    def render(self, r) -> list[str]:
        """Every ``add rule`` line for one rule, across the chains of this mode."""
        verdict = VERDICTS[r.action].format(rate=self.rate_limit_pps)
        return [f'add rule {TABLE} {chain} {match} {verdict} comment "{r.rule_id}"'
                for chain in self.chains for match in self._matches(r, chain)]

    def script(self, rules: Iterable) -> str:
        lines = [f"add table {TABLE}", *self._antispoof()]
        for chain in self.chains:
            lines.append(f"add chain {TABLE} {chain} {{ type filter hook {chain} priority {PRIORITY} ; "
                         "policy accept ; }")
            lines.append(f"flush chain {TABLE} {chain}")
        for chain in self.chains:
            if chain == "input":
                lines.append(f'add rule {TABLE} input iif lo accept comment "cs-loopback"')
            if chain == "output":
                lines.append(f'add rule {TABLE} output oif lo accept comment "cs-loopback"')
            for net in self.mgmt_nets:
                for direction in {"input": ("saddr",), "output": ("daddr",)}.get(chain, ("saddr", "daddr")):
                    lines.append(f'add rule {TABLE} {chain} {_addr(direction, net)} accept comment "cs-mgmt"')
        order = {a: i for i, a in enumerate(SEVERITY_ORDER)}
        for r in sorted(rules, key=lambda r: (order[r.action], r.rule_id)):
            lines.extend(self.render(r))
        return "\n".join(lines) + "\n"

    def _antispoof(self) -> list[str]:
        """Strict reverse-path check (RFC 3704): would a reply leave through the interface this
        packet came in on? It breaks networks with asymmetric routes, so it is off by default, and
        ``monitor`` counts what ``drop`` would drop. The chain is always rebuilt, so turning the
        check off removes its rules. Management networks are exempt, so it cannot lock anyone out.
        """
        chain = f"{TABLE} cs_antispoof"
        out = [f"add chain {chain} {{ type filter hook prerouting priority -150 ; policy accept ; }}",
               f"flush chain {chain}"]
        if self.antispoof != "off":
            out.append(f'add rule {chain} iif lo accept comment "cs-antispoof-ok"')
            # A host with no address yet (DHCP, and IPv6 duplicate address detection)
            out.append(f'add rule {chain} ip saddr 0.0.0.0 accept comment "cs-antispoof-ok"')
            out.append(f'add rule {chain} ip6 saddr :: accept comment "cs-antispoof-ok"')
            out.append(f'add rule {chain} ip6 saddr fe80::/10 accept comment "cs-antispoof-ok"')
            out += [f'add rule {chain} {_addr("saddr", net)} accept comment "cs-antispoof-ok"' for net in self.mgmt_nets]
            verdict = " drop" if self.antispoof == "drop" else ""
            out.append(f'add rule {chain} fib saddr . iif oif missing counter{verdict} comment "cs-antispoof"')
        return out

    # ---------------------------------------------------------------- kernel access
    def _nft(self, *args: str, stdin: str | None = None) -> str:
        if shutil.which("nft") is None:
            raise EnforcementError("nft binary not found; install the nftables package")
        try:
            p = subprocess.run(["nft", *args], input=stdin, capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise EnforcementError(f"nft did not run: {e}") from e
        if p.returncode != 0:
            detail = (p.stderr or p.stdout).strip().splitlines()
            raise EnforcementError(f"nft failed: {detail[0] if detail else 'exit ' + str(p.returncode)}")
        return p.stdout

    def _listing(self) -> str:
        # -s omits counters, so identical rules always produce identical text
        return "".join(self._nft("-s", "list", "chain", *TABLE.split(), c) for c in (*self.chains, "cs_antispoof"))

    def _kernel_rules(self) -> list[dict]:
        out = []
        for chain in (*self.chains, "cs_antispoof"):
            data = json.loads(self._nft("-j", "list", "chain", *TABLE.split(), chain))
            out.extend(item["rule"] for item in data.get("nftables", []) if "rule" in item)
        return out

    def unchanged(self, rules: Iterable) -> bool:
        """True if ``rules`` render to exactly what was last applied (does not read the kernel)."""
        return self._applied_script is not None and self._applied_script == self.script(rules)

    def in_sync(self, rules: Iterable) -> bool:
        """True if the kernel still holds exactly what was last applied for ``rules``."""
        if not self.execute:
            return self._applied_script == self.script(rules)
        if self._fingerprint is None or self._applied_script != self.script(rules):
            return False
        try:
            return self._listing() == self._fingerprint
        except EnforcementError:
            return False        # table removed or nft unavailable; sync() reports the real error

    def sync(self, rules: Iterable) -> set[str]:
        """Make the kernel match ``rules``. Returns rule ids confirmed present, or raises."""
        rules = list(rules)
        script = self.script(rules)
        self.last_script = script
        if not self.execute:
            self._applied_script = script
            return set()
        try:
            live = self._read_counters()
        except EnforcementError:
            live = Counter()                        # first run, or our table was removed
        self._fingerprint = None                    # unknown until the readback below succeeds
        self._nft("-f", "-", stdin=script)
        self._totals.update(live)                   # flushing reset the kernel counters
        keep = {r.rule_id for r in rules}
        self._totals = Counter({k: v for k, v in self._totals.items() if k in keep or k.startswith("cs-")})
        expected = Counter()
        for r in rules:
            expected[r.rule_id] += len(self.render(r))
        kernel = self._kernel_rules()
        if self.antispoof != "off" and not any(k.get("comment") == "cs-antispoof" for k in kernel):
            raise EnforcementError("the anti-spoofing rule is not in the kernel")
        found = Counter(k.get("comment") for k in kernel if not str(k.get("comment", "")).startswith("cs-"))
        if found != expected:
            missing = sorted(str(k) for k in (expected - found))
            extra = sorted(str(k) for k in (found - expected))
            raise EnforcementError(f"kernel readback mismatch: missing={missing[:5]} unexpected={extra[:5]}")
        self._fingerprint = self._listing()
        self._applied_script = script
        return set(expected)

    def counters(self) -> dict[str, int]:
        """Packets matched per rule id since this process first applied it, from the kernel.

        Zero means no packet has matched yet. A missing rule id means the count is unknown.
        """
        if not self.execute:
            return {}
        live = self._read_counters()
        return {k: self._totals[k] + live[k] for k in {*self._totals, *live}}

    def _read_counters(self) -> Counter:
        hits: Counter = Counter()
        for k in self._kernel_rules():
            for ex in k.get("expr", []):
                if isinstance(ex.get("counter"), dict):
                    hits[k.get("comment", "")] += int(ex["counter"].get("packets", 0))
        return hits

    def teardown(self) -> None:
        """Emergency disable: remove our table and nothing else. Safe to call repeatedly."""
        self._fingerprint = self._applied_script = None
        if self.execute:
            # 'add' first makes this succeed when the table does not exist
            self._nft("-f", "-", stdin=f"add table {TABLE}\ndelete table {TABLE}\n")
