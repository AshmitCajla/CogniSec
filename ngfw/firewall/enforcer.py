"""Policy Enforcement Point: the dynamic firewall rule table.

The rule table is the *desired* state. Backends:

* ``dryrun``   - default; nothing is sent to the kernel. Rules report ``simulated``.
* ``nftables`` - desired state is reconciled into the kernel and read back
  (:mod:`ngfw.firewall.nft`). Without ``execute`` it only renders, and rules report ``simulated``.

A rule reports ``enforced`` only after the kernel readback confirmed it, and ``failed`` when
enforcement was requested but is not in place. Callers must not describe ``failed`` or
``simulated`` as a block.
"""
from __future__ import annotations

import contextlib
import functools
import ipaddress
import logging
import math
import os
import re
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field, fields

from .nft import EnforcementError, NftablesBackend

log = logging.getLogger("ngfw.enforcer")

ACTIONS = ("ALLOW", "MONITOR", "RATE_LIMIT", "BLOCK", "ISOLATE")
DISRUPTIVE = ("RATE_LIMIT", "BLOCK", "ISOLATE")
PROTOCOLS = ("tcp", "udp", "icmp")
_RULE_ID = re.compile(r"r-[0-9a-f]{8,32}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")


class RuleError(ValueError):
    """The rule is malformed or unsafe and was not accepted."""


@functools.lru_cache(maxsize=65_536)
def _address(ip: str):
    """Parse an address once and remember it: the packet path checks every rule against it.
    IPv4-mapped IPv6 becomes IPv4, so it cannot dodge a rule."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return getattr(a, "ipv4_mapped", None) or a


def parse_network(value, what: str = "address"):
    """Parse an IP or CIDR strictly. IPv4-mapped IPv6 becomes IPv4, so it cannot dodge a rule."""
    text = str(value).strip()
    if "%" in text:
        raise RuleError(f"{what} must not contain a zone id")
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise RuleError(f"{what} is not a valid IP address or network") from None
    mapped = getattr(net.network_address, "ipv4_mapped", None)
    if mapped is not None and net.prefixlen >= 96:
        net = ipaddress.ip_network(f"{mapped}/{net.prefixlen - 96}", strict=False)
    if net.prefixlen == 0:
        raise RuleError(f"{what} must not cover the entire address space")
    return net


def _text(net) -> str:
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)


@dataclass
class Rule:
    action: str
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    reason: str = ""
    source: str = "manual"  # manual:<user> | soar:<playbook> | rl | protection | ...
    ttl_seconds: int | None = 3600
    rule_id: str = field(default_factory=lambda: f"r-{uuid.uuid4().hex[:8]}")
    created: float = field(default_factory=time.time)
    hits: int = 0
    proto: str | None = None

    def __post_init__(self) -> None:
        if self.action not in ACTIONS:
            raise RuleError(f"action must be one of {', '.join(ACTIONS)}")
        if not _RULE_ID.fullmatch(str(self.rule_id)):
            raise RuleError("invalid rule id")
        self.src_net = parse_network(self.src_ip, "source") if self.src_ip else None
        self.dst_net = parse_network(self.dst_ip, "destination") if self.dst_ip else None
        self.src_ip = _text(self.src_net) if self.src_net else None
        self.dst_ip = _text(self.dst_net) if self.dst_net else None
        if self.src_net is None and self.dst_net is None:
            raise RuleError("a rule needs a source or destination; it would otherwise match all traffic")
        if self.src_net and self.dst_net and self.src_net.version != self.dst_net.version:
            raise RuleError("source and destination must be the same IP version")
        if self.proto is not None:
            self.proto = str(self.proto).lower()
            if self.proto not in PROTOCOLS:
                raise RuleError(f"protocol must be one of {', '.join(PROTOCOLS)}")
        if self.dst_port is not None:
            if isinstance(self.dst_port, bool) or not isinstance(self.dst_port, int) \
                    or not 1 <= self.dst_port <= 65535:
                raise RuleError("port must be a whole number from 1 to 65535")
            if self.proto == "icmp":
                raise RuleError("icmp has no ports")
        if self.action == "ISOLATE":
            if self.src_net is None or self.dst_net or self.dst_port is not None or self.proto:
                raise RuleError("ISOLATE takes only a source host")
            if self.src_net.prefixlen != self.src_net.max_prefixlen:
                raise RuleError("ISOLATE applies to a single host, not a network")
        if self.ttl_seconds is not None:
            if not math.isfinite(self.ttl_seconds) or not 0 <= self.ttl_seconds <= 10 * 365 * 86400:
                raise RuleError("expiry must be between 0 seconds and 10 years, or none")
            self.ttl_seconds = int(self.ttl_seconds)
        self.reason = _CONTROL.sub(" ", str(self.reason or ""))[:500]
        self.source = _CONTROL.sub(" ", str(self.source or "manual"))[:100]

    @property
    def expires(self) -> float | None:
        return None if self.ttl_seconds is None else self.created + self.ttl_seconds

    @property
    def selector(self) -> tuple:
        return self.action, self.src_ip, self.dst_ip, self.dst_port, self.proto

    @staticmethod
    def _hit(net, ip: str) -> bool:
        a = _address(ip)
        if a is None:
            return False
        return a == net.network_address if net.prefixlen == net.max_prefixlen else a in net

    def matches(self, src: str, dst: str, port: int, proto: str | None = None) -> bool:
        if self.action == "ISOLATE":  # quarantine: any traffic from or to the host
            return self._hit(self.src_net, src) or self._hit(self.src_net, dst)
        if self.src_net is not None and not self._hit(self.src_net, src):
            return False
        if self.dst_net is not None and not self._hit(self.dst_net, dst):
            return False
        if self.dst_port is not None and (proto == "icmp" or self.dst_port != int(port)):
            return False
        return self.proto is None or proto is None or self.proto == proto

    def to_dict(self) -> dict:
        d = asdict(self)
        d["expires"] = self.expires
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Rule":
        names = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in d.items() if k in names})


class Enforcer:
    """Dynamic firewall rule table, optionally shared through a ``StateStore``.

    If the store becomes unreachable the last known rules stay in force (fail-static), new rules
    are kept locally and written back when the store returns, and :meth:`status` is unhealthy.
    """

    NS = "fw_rules"

    def __init__(self, backend: str = "dryrun", execute: bool = False, store=None, cache_ttl: float = 1.0,
                 mode: str = "forward", mgmt_cidrs: list[str] | None = None, lock_path: str | None = None,
                 antispoof: str | None = None):
        if backend not in ("dryrun", "nftables"):
            raise ValueError(f"unknown firewall backend {backend!r}; use 'dryrun' or 'nftables'")
        self.store = store
        self.rules: dict[str, Rule] = {}
        self.lock = threading.RLock()
        if mgmt_cidrs is None:
            mgmt_cidrs = [c for c in os.getenv("NGFW_MGMT_CIDRS", "").split(",") if c.strip()]
        self.mgmt_nets = [parse_network(c, "management network") for c in mgmt_cidrs]
        self.backend = (NftablesBackend(execute, mode, self.mgmt_nets, antispoof=antispoof or
                                        os.getenv("NGFW_ANTISPOOF") or "off") if backend == "nftables" else None)
        self.configured_live = bool(self.backend and execute)
        self.live = self.configured_live
        self.suspended = False      # emergency stop: saved in the store, so it survives restarts
        # Processes on one machine that share a table (API and NFQUEUE) must serialise read+apply
        self.lock_path = lock_path or os.getenv("NGFW_LOCK_FILE")
        self._depth = 0
        self.cache_ttl = cache_ttl
        self._cache_at = 0.0
        self._confirmed: set[str] = set()
        self._unsaved: dict[str, Rule] = {}
        self._undeleted: set[str] = set()
        self.kernel_error: str | None = None
        self.state_error: str | None = None
        self.last_sync: float | None = None
        self.drift_repairs = 0
        if self.live:
            self.reconcile()    # adopt stored rules and clear leftovers from a previous process

    # -- store --------------------------------------------------------------------------
    def _load(self) -> None:
        """Replace the cache from the store, or keep the last known rules if it is unavailable."""
        if self.store is None:
            return
        try:
            for rid in list(self._undeleted):
                self.store.hdel(self.NS, rid)
                self._undeleted.discard(rid)
            for rid, r in list(self._unsaved.items()):
                left = None if r.expires is None else int(r.expires - time.time())
                if left is None or left > 0:
                    self.store.hset(self.NS, rid, r.to_dict(), ttl=left)
                del self._unsaved[rid]
            raw = self.store.hvals(self.NS)
        except Exception as e:
            if self.state_error is None:
                log.error("state store unavailable; keeping the last known rules: %s", e)
            self.state_error = f"{type(e).__name__}: {e}"
            self._drop_expired()
            self._cache_at = time.time()
            return
        loaded = {}
        for d in raw:
            try:
                r = Rule.from_dict(d)
                loaded[r.rule_id] = r
            except (RuleError, TypeError) as e:
                log.error("ignoring invalid stored rule %r: %s", str(d.get("rule_id"))[:40], e)
        for rid, r in loaded.items():       # hit counts are local to this process
            if rid in self.rules:
                r.hits = self.rules[rid].hits
        self.rules = loaded
        self.state_error = None
        self._cache_at = time.time()

    def _refresh(self) -> None:
        if self.store is not None and time.time() - self._cache_at >= self.cache_ttl:
            with self.lock:
                self._load()

    def _save(self, r: Rule) -> None:
        if self.store is None:
            return
        self._unsaved[r.rule_id] = r
        try:
            self.store.hset(self.NS, r.rule_id, r.to_dict(), ttl=r.ttl_seconds)
            del self._unsaved[r.rule_id]
        except Exception as e:
            self.state_error = f"{type(e).__name__}: {e}"
            log.error("rule %s is active on this node but not saved: %s", r.rule_id, e)

    def _delete(self, rule_id: str) -> None:
        if self.store is None:
            return
        self._unsaved.pop(rule_id, None)
        self._undeleted.add(rule_id)
        try:
            self.store.hdel(self.NS, rule_id)
            self._undeleted.discard(rule_id)
        except Exception as e:
            self.state_error = f"{type(e).__name__}: {e}"
            log.error("rule %s removed on this node but not from the store: %s", rule_id, e)

    def _drop_expired(self) -> int:
        now = time.time()
        dead = [i for i, r in self.rules.items() if r.expires is not None and now > r.expires]
        for i in dead:
            del self.rules[i]
        return len(dead)

    @contextlib.contextmanager
    def _exclusive(self):
        with self.lock:
            # Re-entrant: a second flock on a new descriptor would deadlock this very process.
            if not self.lock_path or self._depth:
                self._depth += 1
                try:
                    yield
                finally:
                    self._depth -= 1
                return
            import fcntl
            with open(self.lock_path, "a") as f:
                fcntl.flock(f, fcntl.LOCK_EX)
                self._depth += 1
                try:
                    yield
                finally:
                    self._depth -= 1
                    fcntl.flock(f, fcntl.LOCK_UN)

    # -- kernel -------------------------------------------------------------------------
    def _push(self) -> bool:
        """Reconcile the cached rules into the kernel. Caller holds the lock."""
        if self.backend is None or self.suspended:
            return True
        try:
            self._confirmed = self.backend.sync(self.rules.values())
            self.kernel_error = None
            self.last_sync = time.time()
            return True
        except EnforcementError as e:
            self._confirmed = set()
            self.kernel_error = str(e)
            log.error("ENFORCEMENT FAILURE: %s", e)
            return False

    def reconcile(self) -> bool:
        """Re-read desired state and repair the kernel if it differs. Returns health."""
        with self._exclusive():
            self._load()
            if self._sync_suspended():      # in simulation too, so the console shows the truth
                return self.kernel_error is None
            if self.backend is None:
                return True
            if self.kernel_error is None and self.backend.in_sync(self.rules.values()):
                return True
            # nothing we want has changed, yet the kernel differs: someone else changed it
            if self.live and self.kernel_error is None and self.backend.unchanged(self.rules.values()):
                self.drift_repairs += 1
                log.warning("kernel rules changed outside CogniSecure; restoring the desired state")
            return self._push()

    def _sync_suspended(self) -> bool:
        """Follow the shared emergency stop, which any process or the command line may set."""
        if self.store is not None:
            try:
                want = bool((self.store.hget("settings", "enforcement") or {}).get("suspended"))
            except Exception as e:
                self.state_error = f"{type(e).__name__}: {e}"
                want = self.suspended       # unknown: keep the current state
            if want and (not self.suspended or self.kernel_error):
                try:
                    self._stop()
                except EnforcementError as e:
                    log.error("%s", e)
            elif not want and self.suspended:
                self.suspended, self.live = False, self.configured_live
        return self.suspended

    def _stop(self) -> None:
        self.suspended, self.live = True, False
        self._confirmed = set()
        try:
            if self.backend:
                self.backend.teardown()
            self.kernel_error = None
        except EnforcementError as e:
            self.kernel_error = f"emergency stop could not remove the kernel rules: {e}"
            raise

    def protected_by_mgmt(self, rule: Rule) -> str | None:
        """The management network a disruptive rule would cut off, if any."""
        if rule.action not in DISRUPTIVE:
            return None
        # A destination limited to a source cannot affect management unless the source overlaps.
        target = rule.src_net or rule.dst_net
        if target is None:      # it would match everyone. Rule() refuses this too
            return "(it would affect every address)"
        for net in self.mgmt_nets:
            if target.version == net.version and target.overlaps(net):
                return str(net)
        return None

    def is_mgmt(self, ip: str) -> bool:
        return bool(self.mgmt_nets) and any(Rule._hit(n, ip) for n in self.mgmt_nets)

    def enforcement(self, rule_id: str) -> str:
        if self.suspended:
            return "emergency_stop"
        if not self.live:
            return "simulated"
        return "enforced" if rule_id in self._confirmed else "failed"

    # -- public API ---------------------------------------------------------------------
    def add(self, rule: Rule, strict: bool = False) -> Rule:
        """Add or refresh a rule.

        ``strict`` (operator changes) undoes the change and raises if the kernel rejects it.
        Otherwise the rule stays desired, reports ``failed``, and is retried by housekeeping.
        """
        net = self.protected_by_mgmt(rule)
        if net:
            raise RuleError(f"refused: this would affect the management network {net}")
        with self._exclusive():
            self._load()
            current = next((r for r in self.rules.values() if r.selector == rule.selector), None)
            before = current.to_dict() if current else None
            if current:
                now = time.time()
                remaining = None if current.expires is None else current.expires - now
                if rule.ttl_seconds is None:            # a permanent rule outranks a timed one
                    current.ttl_seconds, current.source = None, rule.source
                elif remaining is not None:             # never shorten an existing rule
                    current.ttl_seconds = int(max(rule.ttl_seconds, remaining))
                current.created, current.reason = now, rule.reason
                target = current
            else:
                target = self.rules[rule.rule_id] = rule
            self._save(target)
            # renewing an expiry changes nothing in the kernel, so skip the nft round trip
            renewed = (before is not None and not strict and self.kernel_error is None
                       and self.backend is not None and self.backend.unchanged(self.rules.values()))
            if not (renewed or self._push()) and strict:
                error = self.kernel_error
                if before:
                    self.rules[target.rule_id] = Rule.from_dict(before)
                    self._save(self.rules[target.rule_id])
                else:
                    self.rules.pop(target.rule_id, None)
                    self._delete(target.rule_id)
                raise EnforcementError(error)
        log.info("rule %s %s src=%s dst=%s port=%s [%s] (%s)", target.rule_id, target.action, target.src_ip,
                 target.dst_ip, target.dst_port, self.enforcement(target.rule_id), target.reason)
        return target

    def remove(self, rule_id: str, strict: bool = False) -> bool:
        with self._exclusive():
            self._load()
            r = self.rules.pop(rule_id, None)
            if r is None:
                return False
            self._delete(rule_id)
            if not self._push() and strict:
                error = self.kernel_error
                self.rules[rule_id] = r
                self._undeleted.discard(rule_id)
                self._save(r)
                raise EnforcementError(error)
        return True

    def expire(self) -> int:
        """Drop expired rules from the table *and* the kernel, and repair drift."""
        with self._exclusive():
            before = set(self.rules)
            if self.store is None:
                self._drop_expired()
            self.reconcile()
            return len(before - set(self.rules))

    def check(self, src: str, dst: str, port: int, proto: str | None = None) -> Rule | None:
        """Most severe matching rule wins (ISOLATE > BLOCK > RATE_LIMIT > MONITOR > ALLOW)."""
        self._refresh()
        best = None
        if self.suspended:
            return None
        with self.lock:
            for r in self.rules.values():
                if (best is None or ACTIONS.index(r.action) > ACTIONS.index(best.action)) \
                        and r.matches(src, dst, port, proto):
                    best = r
            if best:
                best.hits += 1
        return best

    def get(self, rule_id: str) -> Rule | None:
        self._refresh()
        return self.rules.get(rule_id)

    def list(self) -> list[dict]:
        self._refresh()
        with self.lock:
            return [{**r.to_dict(), "enforcement": self.enforcement(r.rule_id)}
                    for r in sorted(self.rules.values(), key=lambda r: -r.created)]

    def status(self) -> dict:
        with self.lock:
            return {
                "backend": "nftables" if self.backend else "dryrun",
                "mode": self.backend.mode if self.backend else None,
                "live": self.live, "configured_live": self.configured_live, "suspended": self.suspended,
                "healthy": self.kernel_error is None and self.state_error is None,
                "kernel_error": self.kernel_error, "state_error": self.state_error,
                "rules_desired": len(self.rules), "rules_enforced": len(self._confirmed),
                "last_sync": self.last_sync, "drift_repairs": self.drift_repairs,
                "management_networks": [str(n) for n in self.mgmt_nets],
                "antispoof": self.backend.antispoof if self.backend else "off",
            }

    def emergency_disable(self) -> None:
        """Stop all enforcement now and remember it. Rules stay listed but are not applied."""
        with self._exclusive():
            log.critical("EMERGENCY STOP: removing all CogniSecure kernel rules")
            try:
                if self.store is not None:
                    self.store.hset("settings", "enforcement", {"suspended": True})
            finally:
                self._stop()        # open the network even if saving the state failed

    def resume(self) -> bool:
        """Cancel the emergency stop and reapply the current rules."""
        with self._exclusive():
            if self.store is not None:
                self.store.hset("settings", "enforcement", {"suspended": False})
            self.suspended, self.live = False, self.configured_live
            return self.reconcile()
