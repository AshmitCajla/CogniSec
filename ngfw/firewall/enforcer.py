"""Policy Enforcement Point: the dynamic firewall rule table.

Rules are matched *before* the AI engine (fast path), carry a TTL so AI-generated blocks
expire automatically, and are rendered to a backend:

* ``dryrun``   - default; rules only live in memory (safe for demos / CI)
* ``nftables`` - renders real ``nft`` commands into the ``inet cognisecure`` table and, if
                 ``execute=True`` and running as root on Linux, applies them.
"""
from __future__ import annotations

import logging
import shutil
import subprocess
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field

log = logging.getLogger("ngfw.enforcer")

ACTIONS = ("ALLOW", "MONITOR", "RATE_LIMIT", "BLOCK", "ISOLATE")


@dataclass
class Rule:
    action: str
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    reason: str = ""
    source: str = "manual"  # manual | soar:<playbook> | rl | zerotrust
    ttl_seconds: int | None = 3600
    rule_id: str = field(default_factory=lambda: f"r-{uuid.uuid4().hex[:8]}")
    created: float = field(default_factory=time.time)
    hits: int = 0

    @property
    def expires(self) -> float | None:
        return None if self.ttl_seconds is None else self.created + self.ttl_seconds

    def matches(self, src: str, dst: str, port: int) -> bool:
        if self.action == "ISOLATE":  # quarantine: any traffic from or to the host
            return self.src_ip in (src, dst)
        return ((self.src_ip is None or self.src_ip == src) and (self.dst_ip is None or self.dst_ip == dst)
                and (self.dst_port is None or int(self.dst_port) == int(port)))

    def to_dict(self) -> dict:
        d = asdict(self)
        d["expires"] = self.expires
        return d


class NftablesBackend:
    TABLE = "inet cognisecure"

    def __init__(self, execute: bool = False, mode: str = "forward"):
        self.execute = execute and shutil.which("nft") is not None
        self.mode = mode                 # "forward" = inline gateway, "host" = protect THIS machine
        self.chain = "input" if mode == "host" else "forward"
        self.chains = ["input", "output"] if mode == "host" else ["forward"]
        self.commands: list[str] = []
        self._run(f"add table {self.TABLE}")
        hook = "input" if mode == "host" else "forward"
        self._run(f"add chain {self.TABLE} {self.chain} {{ type filter hook {hook} priority -10 ; policy accept ; }}")
        if mode == "host":
            # so ISOLATE can also cut traffic this box sends back to a quarantined peer
            self._run(f"add chain {self.TABLE} output {{ type filter hook output priority -10 ; policy accept ; }}")

    def _run(self, cmd: str) -> None:
        self.commands.append("nft " + cmd)
        if self.execute:
            try:
                subprocess.run(["nft", *cmd.split()], check=True, capture_output=True, timeout=5)
            except Exception as e:  # pragma: no cover - needs root
                log.warning("nft failed: %s (%s)", cmd, e)

    def _handles_for(self, rule_id: str) -> list[tuple[str, str]]:
        """Resolve (chain, handle) for every live rule tagged with ``rule_id`` via its comment.

        Real nftables rule deletion needs the kernel-assigned handle, which is only known after
        the rule exists. We read it back from ``nft -a list`` rather than guessing, so TTL expiry
        and manual removal actually unprogram the rule instead of leaving it in place forever.
        """
        if not self.execute:  # pragma: no cover - needs nft/root
            return []
        found: list[tuple[str, str]] = []
        for chain in self.chains:
            try:
                out = subprocess.run(["nft", "-a", "list", "chain", *self.TABLE.split(), chain],
                                     check=True, capture_output=True, timeout=5, text=True).stdout
            except Exception as e:  # pragma: no cover - needs nft/root
                log.warning("nft list failed: %s (%s)", chain, e)
                continue
            for line in out.splitlines():
                if f'comment "{rule_id}"' in line and "# handle " in line:
                    found.append((chain, line.rsplit("# handle ", 1)[1].strip()))
        return found

    def render(self, r: Rule) -> str:
        m = []
        if r.action == "ISOLATE":
            return f"add rule {self.TABLE} {self.chain} ip saddr {r.src_ip} drop comment \"{r.rule_id}\""
        if r.src_ip:
            m.append(f"ip saddr {r.src_ip}")
        if r.dst_ip:
            m.append(f"ip daddr {r.dst_ip}")
        if r.dst_port:
            m.append(f"tcp dport {r.dst_port}")
        verdict = {"BLOCK": "drop", "RATE_LIMIT": "limit rate over 50/second drop", "MONITOR": "log prefix \"cs-mon \"",
                   "ALLOW": "accept"}[r.action]
        return f"add rule {self.TABLE} {self.chain} {' '.join(m)} {verdict} comment \"{r.rule_id}\""

    def apply(self, r: Rule) -> str:
        cmd = self.render(r)
        self._run(cmd)
        if r.action == "ISOLATE":
            # cut the reverse direction too: on a host that's the output chain, on a gateway the same chain
            other = "output" if self.mode == "host" else self.chain
            self._run(f"add rule {self.TABLE} {other} ip daddr {r.src_ip} drop comment \"{r.rule_id}\"")
        return "nft " + cmd

    def remove(self, r: Rule) -> None:
        # Look the handle(s) up by comment and delete for real, so expired/removed rules are
        # actually unprogrammed from the kernel (an ISOLATE leaves two rules, hence the loop).
        for chain, handle in self._handles_for(r.rule_id):
            self._run(f"delete rule {self.TABLE} {chain} handle {handle}")
        if not self.execute:  # keep the intent in the audit trail for dryrun/CI
            self.commands.append(f"nft delete rule {self.TABLE} {self.chain} handle <{r.rule_id}>")


class Enforcer:
    """Dynamic firewall rule table.

    With no ``store`` it keeps rules in-process (the original prototype behaviour). With a
    shared ``StateStore`` the rule table is shared across every worker and gateway and rules
    carry the store's TTL, so a block set by one node is enforced by all of them and expires
    on its own. ``check()`` reads from a short-lived local cache so the per-flow hot path does
    not hit the store on every packet.
    """

    NS = "fw_rules"

    def __init__(self, backend: str = "dryrun", execute: bool = False, store=None, cache_ttl: float = 1.0,
                 mode: str = "forward"):
        self.store = store
        self.rules: dict[str, Rule] = {}  # local cache (also the source of truth in memory mode)
        self.lock = threading.Lock()
        self.backend = NftablesBackend(execute, mode) if backend == "nftables" else None
        self.stats = {"blocked": 0, "rate_limited": 0, "isolated": 0, "monitored": 0}
        self.cache_ttl = cache_ttl
        self._cache_at = 0.0

    # -- store sync ---------------------------------------------------------------------
    def _refresh(self) -> None:
        if self.store is None:
            return
        now = time.time()
        if now - self._cache_at < self.cache_ttl:
            return
        with self.lock:
            self.rules = {d["rule_id"]: Rule(**{k: v for k, v in d.items() if k != "expires"})
                          for d in self.store.hvals(self.NS)}
            self._cache_at = now

    def add(self, rule: Rule) -> Rule:
        self._refresh()
        with self.lock:
            for r in self.rules.values():
                if (r.action, r.src_ip, r.dst_ip, r.dst_port) == (rule.action, rule.src_ip, rule.dst_ip, rule.dst_port):
                    r.created, r.reason = time.time(), rule.reason
                    if self.store is not None:
                        self.store.hset(self.NS, r.rule_id, r.to_dict(), ttl=r.ttl_seconds)
                    return r
            self.rules[rule.rule_id] = rule
        if self.store is not None:
            self.store.hset(self.NS, rule.rule_id, rule.to_dict(), ttl=rule.ttl_seconds)
        if self.backend:
            self.backend.apply(rule)
        log.info("rule %s %s src=%s dst=%s port=%s (%s)", rule.rule_id, rule.action, rule.src_ip, rule.dst_ip,
                 rule.dst_port, rule.reason)
        return rule

    def remove(self, rule_id: str) -> bool:
        with self.lock:
            r = self.rules.pop(rule_id, None)
        if self.store is not None:
            r = r or self._rule_from_store(rule_id)
            self.store.hdel(self.NS, rule_id)
        if r and self.backend:
            self.backend.remove(r)
        return r is not None

    def _rule_from_store(self, rule_id: str) -> Rule | None:
        d = self.store.hget(self.NS, rule_id) if self.store else None
        return Rule(**{k: v for k, v in d.items() if k != "expires"}) if d else None

    def expire(self) -> int:
        if self.store is not None:
            return self.store.expire_due(self.NS)  # native TTL sweep
        now, n = time.time(), 0
        for rid, r in list(self.rules.items()):
            if r.expires is not None and now > r.expires:
                self.remove(rid)
                n += 1
        return n

    def check(self, src: str, dst: str, port: int) -> Rule | None:
        """Most severe matching rule wins (ISOLATE > BLOCK > RATE_LIMIT > MONITOR > ALLOW)."""
        self._refresh()
        best = None
        with self.lock:
            for r in self.rules.values():
                if r.matches(src, dst, port) and (best is None or ACTIONS.index(r.action) > ACTIONS.index(best.action)):
                    best = r
            if best:
                best.hits += 1
        return best

    def list(self) -> list[dict]:
        self._refresh()
        return [r.to_dict() for r in sorted(self.rules.values(), key=lambda r: -r.created)]
