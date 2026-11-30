"""Each state has a meaning, valid changes, a real cause in the product, and an audit record."""
import itertools
import time

import pytest

from ngfw.firewall import states
from ngfw.firewall.enforcer import Enforcer, Rule
from ngfw.firewall.nft import EnforcementError
from ngfw.firewall.states import DECISIONS, RULE_STATES, TRANSITIONS, Lifecycle, valid
from ngfw.soar.safety import Guardrails, SafetyController
from ngfw.state.store import MemoryStore, SQLiteStore

REQUIRED = {"ALLOW", "BLOCK", "MONITOR", "RATE_LIMIT", "ISOLATE", "UNINSPECTED", "EXPIRED", "PENDING_APPROVAL",
            "ENFORCEMENT_FAILED", "EMERGENCY_STOP"}


def test_every_required_state_is_defined():
    assert REQUIRED <= set(DECISIONS) | set(RULE_STATES)
    assert all(len(text) > 20 for text in (*DECISIONS.values(), *RULE_STATES.values()))
    assert set(TRANSITIONS) - {None} == set(RULE_STATES)
    assert set().union(*TRANSITIONS.values()) <= set(RULE_STATES)
    assert set(states.FROM_ENFORCEMENT.values()) | set(states.FROM_APPROVAL.values()) <= set(RULE_STATES)


def test_final_states_are_final_and_no_state_moves_to_itself():
    for a, b in itertools.product(RULE_STATES, repeat=2):
        if a in ("EXPIRED", "REMOVED", "REJECTED", "EXECUTED") or a == b:
            assert not valid(a, b), (a, b)
    assert not valid("PENDING_APPROVAL", "ENFORCED")     # approval runs an action; it is not enforcement
    assert not valid("REJECTED", "EXECUTED")


class Kernel:
    """Stands in for nft so every outcome can be produced. Real-kernel tests are in tests/enforcement."""
    mode = "forward"

    def __init__(self):
        self.fail, self.applied = False, None

    def unchanged(self, rules):
        return False

    def in_sync(self, rules):
        return not self.fail and self.applied == {r.rule_id for r in rules}

    def sync(self, rules):
        if self.fail:
            raise EnforcementError("nft failed")
        self.applied = {r.rule_id for r in rules}
        return set(self.applied)

    def teardown(self):
        self.applied = set()


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    return MemoryStore() if request.param == "memory" else SQLiteStore(str(tmp_path / "s.db"))


def live(store):
    fw = Enforcer(store=store, cache_ttl=0)
    fw.backend, fw.configured_live, fw.live = Kernel(), True, True
    return fw


def moves(changes):
    assert all(c["valid"] for c in changes), changes
    return [(c["from"], c["to"]) for c in changes]


def test_rule_through_failure_recovery_stop_resume_and_removal(store):
    fw, life = live(store), Lifecycle(store)
    r = fw.add(Rule("BLOCK", src_ip="198.51.100.1"))

    def step():
        return moves(life.observe(fw.list(), []))
    assert step() == [(None, "ENFORCED")]
    assert step() == []                                     # nothing changed, so nothing is recorded
    fw.backend.fail = True
    fw.reconcile()
    assert step() == [("ENFORCED", "ENFORCEMENT_FAILED")]
    fw.backend.fail = False
    fw.reconcile()
    assert step() == [("ENFORCEMENT_FAILED", "ENFORCED")]
    fw.emergency_disable()
    assert fw.list()[0]["enforcement"] == "emergency_stop"
    assert step() == [("ENFORCED", "EMERGENCY_STOP")]
    for _ in range(5):                                      # background work must not resume by itself
        fw.reconcile()
        fw.expire()
    assert fw.backend.applied == set() and step() == []
    fw.add(Rule("BLOCK", src_ip="198.51.100.2"))            # new rules wait too
    assert fw.backend.applied == set() and step() == [(None, "EMERGENCY_STOP")]
    fw.resume()
    assert set(step()) == {("EMERGENCY_STOP", "ENFORCED")} and len(fw.backend.applied) == 2
    fw.remove(r.rule_id)
    assert step() == [("ENFORCED", "REMOVED")]
    assert len(life.history()) == 8


def test_expiry_is_told_apart_from_removal_and_renewal_is_neither(store):
    fw, life = Enforcer(store=store, cache_ttl=0), Lifecycle(store)
    fw.add(Rule("BLOCK", src_ip="198.51.100.1", ttl_seconds=1))
    long = fw.add(Rule("MONITOR", src_ip="198.51.100.2", ttl_seconds=600))
    assert moves(life.observe(fw.list(), [])) == [(None, "SIMULATED")] * 2
    fw.add(Rule("BLOCK", src_ip="198.51.100.1", ttl_seconds=2))     # renewed
    assert life.observe(fw.list(), []) == []
    fw.remove(long.rule_id)
    time.sleep(2.3)
    fw.expire()
    got = {c["action"]: c["to"] for c in life.observe(fw.list(), [])}
    assert got == {"BLOCK": "EXPIRED", "MONITOR": "REMOVED"}


def test_changes_while_the_service_was_down_are_recorded(tmp_path):
    path = str(tmp_path / "s.db")
    fw = Enforcer(store=SQLiteStore(path))
    fw.add(Rule("BLOCK", src_ip="198.51.100.1", ttl_seconds=1))
    assert moves(Lifecycle(SQLiteStore(path)).observe(fw.list(), [])) == [(None, "SIMULATED")]
    time.sleep(1.3)
    after = Enforcer(store=SQLiteStore(path))
    assert moves(Lifecycle(SQLiteStore(path)).observe(after.list(), [])) == [("SIMULATED", "EXPIRED")]


def test_approval_states(store):
    sc, life = SafetyController("assisted", Guardrails(), store), Lifecycle(store)

    def propose(ip):
        disposition, pa = sc.decide("isolate_internal_host", {}, {"src_ip": ip, "dst_ip": "8.8.8.8"})
        assert disposition == "queue"
        return pa
    a, b, c = propose("10.10.1.7"), propose("10.10.1.8"), propose("10.10.1.9")
    assert moves(life.observe([], sc.all_approvals())) == [(None, "PENDING_APPROVAL")] * 3
    sc.reject(a.id, "ann")
    pa = sc.approve(b.id, "ann")
    assert moves(life.observe([], sc.all_approvals())) == [("PENDING_APPROVAL", "REJECTED")]   # b is still running
    pa.status = "executed"
    sc.save(pa)
    assert moves(life.observe([], sc.all_approvals())) == [("PENDING_APPROVAL", "EXECUTED")]
    assert sc.approve(a.id, "ann") is None and sc.reject(b.id, "ann") is None
    assert life.observe([], sc.all_approvals()) == []       # finished ones are not recorded again
    if hasattr(store, "_h") and not isinstance(store, SQLiteStore):
        store.hdel("approvals", c.id)                       # as happens after 24 hours
        assert moves(life.observe([], sc.all_approvals())) == [("PENDING_APPROVAL", "EXPIRED")]


def test_invalid_changes_are_flagged_not_hidden():
    life = Lifecycle()
    life.known["appr-1"] = {"id": "appr-1", "state": "REJECTED"}
    got = life.observe([], [{"id": "appr-1", "status": "executed", "action": "x", "proposed_at": time.time()}])
    assert [(c["to"], c["valid"]) for c in got] == [("EXECUTED", False)]


def test_api_audits_and_shows_states(api):
    h = api.tok["root"]
    rid = api.post("/api/v1/rules", json={"action": "BLOCK", "src_ip": "198.51.100.7", "ttl_seconds": 1},
                   headers=h).json()["rule_id"]
    n = api.server.ngfw()
    n.housekeeping()
    time.sleep(1.3)
    n.housekeeping()
    s = api.get("/api/v1/firewall/states", headers=api.tok["viewer"]).json()
    assert REQUIRED <= set(s["decisions"]) | set(s["states"])
    assert [c["to"] for c in s["history"] if c["id"] == rid] == ["EXPIRED", "SIMULATED"]
    log = open(api.server.AUDIT).read()
    assert f"BLOCK {rid}: SIMULATED to EXPIRED" in log
    api.post("/api/v1/firewall/emergency-stop", json={"reason": "test"}, headers=h)
    api.post("/api/v1/rules", json={"action": "BLOCK", "src_ip": "198.51.100.8"}, headers=h)
    assert api.get("/api/v1/firewall/states", headers=h).json()["counts"]["EMERGENCY_STOP"] == 1


def test_a_store_outage_does_not_look_like_removed_rules(api):
    n = api.server.ngfw()
    n.fw.add(Rule("BLOCK", src_ip="198.51.100.7"))
    n.housekeeping()
    n.fw.state_error = "store is down"
    n.fw.rules = {}
    n._record_states()
    assert not [c for c in n.lifecycle.history() if c["to"] in ("REMOVED", "EXPIRED")]
