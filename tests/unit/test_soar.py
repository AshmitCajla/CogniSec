"""Every playbook step, and every way a response can be incomplete. None may look like a success."""
import os
import queue
import subprocess
import sys
import threading

import pytest

from ngfw.firewall.enforcer import Enforcer, Rule
from ngfw.firewall.nft import EnforcementError
from ngfw.soar import playbooks
from ngfw.soar.playbooks import ALLOWED_ACTIONS, PLAYBOOKS, RUN_STATES, Playbook, SOAREngine, Step, run_status
from ngfw.soar.safety import HARMLESS, Guardrails, SafetyController
from ngfw.state.store import MemoryStore, SQLiteStore
from ngfw.zerotrust.pdp import PolicyDecisionPoint

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
POLICY = os.path.join(ROOT, "config", "policy.yaml")
EV = {"flow_id": "f1", "label": "BOTNET_C2", "confidence": 0.99, "src_ip": "10.10.1.15", "dst_ip": "203.0.113.9",
      "user": "asha", "rationale": "test"}
RULES = [a for a in sorted(ALLOWED_ACTIONS) if a.startswith(("block_", "rate_limit", "isolate"))]


class Notifier:
    def __init__(self, enabled=("webhook",), size=10):
        self.enabled, self.errors, self.q = list(enabled), 0, queue.Queue(size)

    def send(self, ev):
        try:
            self.q.put_nowait(ev)
        except queue.Full:
            self.errors += 1


def engine(mode="autonomous", store=None, **kw):
    store = store or MemoryStore()
    fw = Enforcer(store=store)
    return SOAREngine(fw, PolicyDecisionPoint(POLICY), kw.pop("notifier", Notifier()),
                      SafetyController(mode, Guardrails(), store, **kw), store)


def book(*actions):
    return Playbook("PB-04", "test", ["X"], 0.5, "high", [Step(a, {}) for a in actions])


def live(soar, monkeypatch, state="enforced"):
    monkeypatch.setattr(soar.fw, "enforcement", lambda rid: state)


# -------------------------------------------------------------------- what a run's status means
@pytest.mark.parametrize("steps,want", [
    (["ok", "not_applicable", "skipped"], "completed"), (["ok", "simulated"], "simulated"),
    (["ok", "awaiting_approval"], "awaiting_approval"), (["ok", "blocked"], "held"), (["ok", "rejected"], "held"),
    (["ok", "held"], "held"), (["ok", "error"], "partial"), (["simulated", "timed_out"], "partial"),
    (["error", "awaiting_approval"], "failed"), (["blocked", "error"], "failed"), (["timed_out"], "failed"),
    (["skipped", "not_applicable"], "nothing_to_do"), ([], "nothing_to_do")])
def test_the_least_complete_step_decides(steps, want):
    assert run_status([{"status": s} for s in steps]) == want and want in RUN_STATES
    if want != "completed":         # and adding successes can never turn it into one, unless nothing had applied
        more = run_status([{"status": s} for s in [*steps, "ok", "ok"]])
        assert more != "completed" or want == "nothing_to_do"


def test_an_unknown_step_status_is_never_called_a_success():
    with pytest.raises(ValueError):
        run_status([{"status": "ok"}, {"status": "surprise"}])


# -------------------------------------------------------------------- every step
@pytest.mark.parametrize("pb", PLAYBOOKS, ids=lambda p: p.pb_id)
@pytest.mark.parametrize("mode,state,want", [
    ("autonomous", "enforced", {"completed"}), ("autonomous", "simulated", {"simulated"}),
    ("autonomous", "emergency_stop", {"held"}), ("autonomous", "failed", {"partial"}), ("shadow", "enforced", {"held"}),
    ("assisted", "enforced", {"completed", "awaiting_approval"})])
def test_every_playbook_reports_what_really_happened(pb, mode, state, want, monkeypatch):
    soar = engine(mode)
    live(soar, monkeypatch, state)
    run = soar.run(pb, {**EV, "label": pb.triggers[0]})
    assert run.status in want, run.steps
    assert [s["action"] for s in run.steps] == [s.action for s in pb.steps]
    if mode == "shadow":
        assert not soar.fw.list() and not soar.tickets
    if state == "failed":
        assert all("retried" in s["detail"] for s in run.steps if s["status"] == "error")


def test_every_action_is_tested_with_the_firewall_failing(monkeypatch):
    for action in RULES:
        soar = engine()
        monkeypatch.setattr(soar.fw, "add", lambda r: (_ for _ in ()).throw(OSError("disk")))
        run = soar.run(book(action, "open_ticket"), EV)
        assert [s["status"] for s in run.steps] == ["error", "ok"] and run.status == "partial", action
    assert ALLOWED_ACTIONS == set(RULES) | HARMLESS | {"revoke_user_sessions", "force_mfa_target_users"}


def test_unknown_actions_never_run():
    soar = engine()
    for name in ("__init__", "execute", "no_such_action"):
        with pytest.raises(ValueError):
            soar.execute(name, EV, book(), {})
    assert soar.run(book("no_such_action"), EV).status == "failed"


def test_notifying_nobody_or_a_full_queue_is_not_a_success():
    assert engine(notifier=Notifier(enabled=())).run(book("notify"), EV).steps[0]["status"] == "not_applicable"
    assert engine(notifier=None).run(book("notify"), EV).status == "nothing_to_do"
    soar = engine(notifier=Notifier(size=1))
    assert soar.run(book("notify"), EV).steps[0]["detail"].endswith("not confirmed here")
    assert soar.run(book("notify"), EV).status == "failed"


def test_steps_with_nothing_to_act_on_say_so():
    soar = engine()
    assert soar.run(book("revoke_user_sessions"), {**EV, "user": "-"}).status == "nothing_to_do"
    assert soar.run(book("force_mfa_target_users"), EV).status == "nothing_to_do"
    assert soar.run(book("isolate_internal_host"), {**EV, "src_ip": "198.51.100.1"}).status == "nothing_to_do"
    assert soar.run(book("block_external_peer"), {**EV, "dst_ip": "10.10.1.9"}).status == "nothing_to_do"


def test_a_step_that_fails_halfway_undoes_its_own_rules_only(monkeypatch):
    soar = engine()
    real, calls = soar.fw.add, []

    def add(rule):
        calls.append(rule)
        if len(calls) == 3:
            raise ValueError("refused")
        return real(rule)

    monkeypatch.setattr(soar.fw, "add", add)
    run = soar.run(book("block_source", "block_external_peer"), EV)     # 1 rule, then the 2nd of 2 fails
    assert [s["status"] for s in run.steps] == ["simulated", "error"] and run.status == "partial"
    assert "1 rule(s) that this step had made were undone" in run.steps[1]["detail"]
    assert [r["src_ip"] for r in soar.fw.list()] == ["10.10.1.15"]


def test_a_step_that_cannot_be_undone_says_what_is_still_active(monkeypatch):
    soar = engine()
    real, calls = soar.fw.add, []
    monkeypatch.setattr(soar.fw, "add", lambda r: real(r) if not calls.append(1) and len(calls) == 1 else 1 / 0)
    monkeypatch.setattr(soar.fw, "remove", lambda *a, **k: (_ for _ in ()).throw(EnforcementError("nft")))
    step = soar.run(book("block_external_peer"), EV).steps[0]
    rid = soar.fw.list()[0]["rule_id"]
    assert step["status"] == "error" and f"STILL ACTIVE: {rid}" in step["detail"]
    monkeypatch.undo()
    assert soar.safety.rollback("f1", soar.fw)["rules_removed"] == 1 and not soar.fw.list()


def test_steps_stop_starting_after_the_time_limit(monkeypatch):
    soar = engine()
    monkeypatch.setattr(playbooks, "MAX_RUN_S", -1.0)
    run = soar.run(book("block_source", "open_ticket"), EV)
    assert {s["status"] for s in run.steps} == {"timed_out"} and run.status == "failed" and not soar.fw.list()


# -------------------------------------------------------------------- approvals
def test_a_run_waits_until_its_approval_is_done_and_shows_the_real_result(monkeypatch):
    soar = engine("assisted")
    live(soar, monkeypatch)
    first, second = soar.run(book("isolate_internal_host"), EV), soar.run(book("isolate_internal_host"), EV)
    assert first.status == second.status == "awaiting_approval"
    pa = soar.safety.approve(first.steps[0]["approval_id"], "ann")
    soar.execute_approved(pa)
    assert (pa.status, pa.outcome) == ("executed", "ok")
    assert first.status == second.status == "completed" and "approved by ann" in first.steps[0]["detail"]
    assert soar.safety.approve(pa.id, "bob") is None        # only once


def test_a_failed_refused_or_unanswered_approval_is_not_a_success(monkeypatch):
    soar = engine("assisted")
    live(soar, monkeypatch, "failed")
    run = soar.run(book("isolate_internal_host"), EV)
    pa = soar.safety.approve(run.steps[0]["approval_id"], "ann")
    soar.execute_approved(pa)
    assert pa.status == "failed" and run.status == "failed"
    run = soar.run(book("block_destination"), EV)
    pa = soar.safety.reject(run.steps[0]["approval_id"], "ann")
    soar.close_expired()                                    # as if another process had refused it
    assert run.status == "held" and run.steps[0]["status"] == "rejected"
    run = soar.run(book("block_source_to_service"), EV)
    old = soar.safety.pending[run.steps[0]["approval_id"]]
    old.proposed_at -= 90000
    soar.safety.save(old)
    soar.close_expired()
    assert run.status == "held" and "nobody answered" in run.steps[0]["detail"]


# -------------------------------------------------------------------- undo
def test_undo_never_removes_a_rule_that_was_already_there():
    """A playbook that renewed an administrator's block used to let Undo delete it."""
    soar = engine()
    mine = soar.fw.add(Rule("BLOCK", src_ip="10.10.1.15", reason="by hand", source="admin", ttl_seconds=None))
    run = soar.run(book("block_source", "block_destination"), EV)
    assert "already existed" in run.steps[0]["detail"]
    out = soar.safety.rollback("f1", soar.fw)
    assert (out["status"], out["rules_removed"]) == ("undone", 1)
    assert [r["rule_id"] for r in soar.fw.list()] == [mine.rule_id]
    assert soar.safety.rollback("f1", soar.fw)["status"] == "nothing_active"
    assert soar.safety.rollback("unknown", soar.fw)["status"] == "not_found"


def test_undo_reports_what_failed_and_what_cannot_be_undone(monkeypatch):
    soar = engine()
    soar.run(book("block_source", "block_destination", "revoke_user_sessions"), EV)
    real, first = soar.fw.remove, soar.fw.list()[0]["rule_id"]

    def remove(rid, strict=False):
        assert strict       # it must wait for the kernel to confirm
        if rid == first:
            raise EnforcementError("nft failed")
        return real(rid, strict=strict)

    monkeypatch.setattr(soar.fw, "remove", remove)
    out = soar.safety.rollback("f1", soar.fw)
    assert out["status"] == "partial" and list(out["failed"]) == [first] and out["rules_removed"] == 1
    assert "asha" in out["not_undone"][0]


def test_detections_and_approvals_at_the_same_time_record_only_their_own_rules(monkeypatch):
    soar = engine("assisted")
    ids = {}
    for i in range(20):
        run = soar.run(book("block_destination"), {**EV, "flow_id": f"a{i}", "dst_ip": f"198.51.100.{i}"})
        ids[f"a{i}"] = soar.safety.approve(run.steps[0]["approval_id"], "ann")

    def detect():
        for i in range(20):
            soar.run(book("block_source"), {**EV, "flow_id": f"d{i}", "src_ip": f"192.0.2.{i}"})

    def approve():
        for pa in ids.values():
            soar.execute_approved(pa)

    ts = [threading.Thread(target=f) for f in (detect, approve)]
    [t.start() for t in ts], [t.join() for t in ts]
    by_id = {r["rule_id"]: r for r in soar.fw.list()}
    entries = soar.store.hvals("soar_undo")
    assert len(by_id) == len(entries) == 40
    for e in entries:
        r, n = by_id[e["rule_ids"][0]], e["incident"][1:]
        assert len(e["rule_ids"]) == 1
        assert (r["dst_ip"] == f"198.51.100.{n}") if e["incident"][0] == "a" else (r["src_ip"] == f"192.0.2.{n}")


# -------------------------------------------------------------------- restarts
def test_runs_tickets_and_undo_survive_a_restart(tmp_path):
    path = str(tmp_path / "s.db")
    soar = engine(store=SQLiteStore(path))
    soar.run(book("block_source", "open_ticket"), EV)
    soar.run(book("open_ticket"), EV)                       # a repeat adds to the same ticket
    soar.run(book("open_ticket"), {**EV, "src_ip": "10.10.1.99"})
    assert [t["ticket"] for t in soar.tickets] == ["INC-1002", "INC-1001"] and soar.tickets[1]["events"] == 2
    again = engine(store=SQLiteStore(path))
    assert [r.status for r in again.runs] == ["simulated"] and len(again.tickets) == 2
    again.run(book("open_ticket"), {**EV, "src_ip": "10.10.1.98"})
    assert again.tickets[0]["ticket"] == "INC-1003"         # numbers never repeat
    assert again.safety.rollback("f1", again.fw)["status"] == "undone"


def test_a_run_cut_off_by_a_sudden_stop_is_shown_as_interrupted(tmp_path):
    path = str(tmp_path / "s.db")
    r = subprocess.run([sys.executable, "-c", f"""
import os, signal
from tests.unit.test_soar import EV, SQLiteStore, book, engine
soar = engine(store=SQLiteStore({path!r}))
real = soar.fw.add
def add(rule):
    real(rule)
    os.kill(os.getpid(), signal.SIGKILL)        # after the rule is added, before the result is saved
soar.fw.add = add
soar.run(book("block_source", "open_ticket"), EV)"""], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert r.returncode == -9, r.stderr
    again = engine(store=SQLiteStore(path))
    assert [x.status for x in again.runs] == ["interrupted"] and len(again.fw.list()) == 1
    assert engine(store=SQLiteStore(path)).runs[0].status == "interrupted"


# -------------------------------------------------------------------- who may do it
def test_only_allowed_roles_can_approve_refuse_or_undo(api):
    for path in ("approvals/x/approve", "approvals/x/reject", "soar/rollback/x"):
        assert api.post(f"/api/v1/{path}").status_code == 401
        for who in ("viewer", "collector"):
            assert api.post(f"/api/v1/{path}", headers=api.tok[who]).status_code == 403, (path, who)
    assert api.post("/api/v1/approvals/x/approve", headers=api.tok["analyst"]).status_code == 409
    assert api.post("/api/v1/soar/rollback/x", headers=api.tok["analyst"]).json()["status"] == "not_found"
