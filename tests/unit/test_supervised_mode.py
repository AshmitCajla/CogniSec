"""Supervised mode: no detector, rule-based or AI, changes the network until a person approves."""
from ngfw.dataplane.inline import InlineEngine
from ngfw.dataplane.flowtracker import FlowTracker
from ngfw.firewall.enforcer import Enforcer
from ngfw.firewall.protections import ProtectionConfig, ProtectionEngine, Verdict
from ngfw.soar.safety import AWAITING, Guardrails, SafetyController
from ngfw.state.store import MemoryStore, SQLiteStore
from tests.unit.test_soar import engine, live

ATT = "10.10.2.10"


def scan_verdict():
    return Verdict("BLOCK", "PORTSCAN", "40 refused connections in 10 s", 3600, "portscan")


def test_a_detector_rule_is_queued_not_installed():
    store = MemoryStore()
    safety = SafetyController("supervised", Guardrails(), store)
    ok, why = safety.gate_rule("BLOCK", [ATT], event={"label": "PORTSCAN", "src_ip": ATT, "detector": "portscan"})
    assert not ok and why.startswith(AWAITING)
    [pa] = safety.list_pending()
    assert (pa["playbook"], pa["action"], pa["event"]["src_ip"], pa["event"]["origin"]) == \
        ("PB-02", "block_source", ATT, "detection")
    # the same detection again asks the same question, once
    assert safety.gate_rule("BLOCK", [ATT], event={"label": "PORTSCAN", "src_ip": ATT})[1] == why
    assert len(safety.list_pending()) == 1


def test_guardrails_and_trust_still_apply_before_anything_is_proposed():
    safety = SafetyController("supervised", Guardrails(allowlist_ips=[ATT]), MemoryStore())
    ok, why = safety.gate_rule("BLOCK", [ATT], event={"label": "PORTSCAN", "src_ip": ATT})
    assert not ok and "allow-listed" in why and safety.list_pending() == []
    safety = SafetyController("supervised", Guardrails(), MemoryStore())
    safety.trusted = lambda ip: ip == ATT
    assert not safety.gate_rule("BLOCK", [ATT], event={"label": "PORTSCAN", "src_ip": ATT})[0]
    assert safety.list_pending() == []


def test_nothing_is_proposed_when_no_shipped_step_can_carry_it_out():
    safety = SafetyController("supervised", Guardrails(), MemoryStore())
    ok, why = safety.gate_rule("BLOCK", [ATT], event={"label": "UNKNOWN", "src_ip": ATT})
    assert not ok and not why.startswith(AWAITING) and safety.list_pending() == []
    assert safety.gate_rule("MONITOR", [ATT], event={"label": "PORTSCAN", "src_ip": ATT})[0]


def test_ai_recommendations_are_queued_and_marked_as_ai_even_when_the_model_is_not_trusted():
    safety = SafetyController("supervised", Guardrails(), MemoryStore(), ml_trusted=False)
    ok, why = safety.gate_rule("BLOCK", [ATT], ml=True, event={"label": "PORTSCAN", "src_ip": ATT})
    assert not ok and why.startswith(AWAITING)
    assert safety.list_pending()[0]["event"]["origin"] == "ai_recommendation"


def test_the_inline_engine_reports_awaiting_approval_and_installs_nothing():
    store, seen = MemoryStore(), []
    fw = Enforcer(store=store)
    safety = SafetyController("supervised", Guardrails(), store)
    eng = InlineEngine(enforcer=fw, protection=ProtectionEngine(ProtectionConfig()), safety=safety,
                       tracker=FlowTracker(signals=True), on_event=seen.append)
    assert eng._install(scan_verdict(), ATT) is False
    assert fw.list() == [] and seen[0]["enforcement"] == "awaiting_approval"
    assert eng.stats["awaiting_approval"] == 1 and eng.stats["suppressed"] == 0


def test_approval_runs_the_playbook_step_and_undo_removes_only_that_rule(monkeypatch, tmp_path):
    store = SQLiteStore(str(tmp_path / "s.db"))
    sensor = SafetyController("supervised", Guardrails(), store)       # the data plane's process
    sensor.gate_rule("BLOCK", [ATT], event={"label": "PORTSCAN", "src_ip": ATT})
    soar = engine("supervised", store=store)                           # the API's process
    live(soar, monkeypatch)
    [pa] = soar.safety.list_pending()
    approved = soar.safety.approve(pa["id"], "owner")
    soar.execute_approved(approved)
    assert approved.status == "executed" and approved.outcome == "ok"
    [rule] = soar.fw.list()
    assert (rule["action"], rule["src_ip"], rule["source"]) == ("BLOCK", ATT, "soar:PB-02")
    assert soar.safety.approve(pa["id"], "someone-else") is None        # decided once
    out = soar.safety.rollback(pa["id"], soar.fw)
    assert out["status"] == "undone" and out["rules_removed"] == 1 and soar.fw.list() == []


def test_playbook_steps_wait_in_supervised_mode_even_with_a_trusted_model(monkeypatch):
    soar = engine("supervised")
    live(soar, monkeypatch)
    from ngfw.soar.playbooks import PLAYBOOK_BY_LABEL
    run = soar.run(PLAYBOOK_BY_LABEL["PORTSCAN"], {"flow_id": "f9", "label": "PORTSCAN", "confidence": 0.99,
                                                   "src_ip": ATT, "dst_ip": "10.20.0.10"})
    assert run.status == "awaiting_approval" and soar.fw.list() == []


def test_supervised_is_a_mode_the_service_accepts():
    assert "supervised" in SafetyController.MODES


def test_proposals_do_not_use_up_the_cap_for_real_blocks():
    """A scan trips the detector hundreds of times. Waiting for a person blocks nothing."""
    safety = SafetyController("supervised", Guardrails(max_blocks_per_min=5), MemoryStore())
    for _ in range(50):
        ok, why = safety.gate_rule("BLOCK", [ATT], event={"label": "PORTSCAN", "src_ip": ATT})
        assert why.startswith(AWAITING)
    safety.mode = "assisted"            # the cap still applies to automatic blocks
    results = [safety.gate_rule("BLOCK", [f"10.10.2.{n}"])[1] for n in range(10, 20)]
    assert results.count("ok") == 5 and "rate cap" in results[-1]


def test_two_processes_ask_one_question_for_the_same_attacker(tmp_path):
    store = tmp_path / "s.db"
    sensor = SafetyController("supervised", Guardrails(), SQLiteStore(str(store)))
    api = SafetyController("supervised", Guardrails(), SQLiteStore(str(store)))
    a = sensor.gate_rule("BLOCK", [ATT], event={"label": "PORTSCAN", "src_ip": ATT})[1]
    b = api.gate_rule("BLOCK", [ATT], event={"label": "PORTSCAN", "src_ip": ATT})[1]
    assert a == b and len(api.list_pending()) == 1
    pa = api.approve(api.list_pending()[0]["id"], "owner")
    pa.status = "executed"
    api.save(pa)
    c = sensor.gate_rule("BLOCK", [ATT], event={"label": "PORTSCAN", "src_ip": ATT})[1]
    assert c != a and len(api.list_pending()) == 1        # a later attack asks again


def test_undo_by_approval_id_works_when_a_playbook_run_created_the_approval(monkeypatch):
    """A flow's playbook run queues the request, so its event carries the flow's id. Undo by the
    approval id must still find the rule (the cloud gateway's second run got not_found)."""
    from ngfw.soar.playbooks import PLAYBOOK_BY_LABEL
    soar = engine("supervised")
    live(soar, monkeypatch)
    run = soar.run(PLAYBOOK_BY_LABEL["PORTSCAN"], {"flow_id": "flow-77", "label": "PORTSCAN", "confidence": 0.99,
                                                   "src_ip": ATT, "dst_ip": "10.20.0.10"})
    approval = next(s["approval_id"] for s in run.steps if s.get("approval_id"))
    pa = soar.safety.approve(approval, "owner")
    soar.execute_approved(pa)
    assert pa.outcome == "ok" and len(soar.fw.list()) == 1
    out = soar.safety.rollback(pa.id, soar.fw)
    assert out["status"] == "undone" and out["rules_removed"] == 1 and soar.fw.list() == []
    assert soar.safety.rollback("flow-77", soar.fw)["status"] == "nothing_active"      # by flow id still works


def test_old_undo_records_without_an_approval_id_still_match_by_incident():
    store = MemoryStore()
    safety = SafetyController("supervised", Guardrails(), store)
    store.hset("soar_undo", "old", {"id": "old", "incident": "flow-1", "rule_ids": [], "user": None, "ts": 0})
    assert safety.rollback("flow-1", Enforcer(store=store))["status"] == "nothing_active"
    assert safety.rollback("appr-x", Enforcer(store=store))["status"] == "not_found"


def test_a_merged_proposal_shows_the_newest_evidence_and_never_changes_the_decision(tmp_path):
    """A later detection on the same source is merged into the pending question, and the analyst
    sees it (how often, the newest event), instead of only the first, possibly stale, reason."""
    for store in (MemoryStore(), SQLiteStore(str(tmp_path / "s.db"))):
        safety = SafetyController("supervised", Guardrails(), store)
        safety.gate_rule("BLOCK", [ATT], event={"label": "DOS", "src_ip": ATT, "dst_ip": "1.0.0.1"})
        [first] = safety.list_pending()
        assert (first["repeats"], first["latest_event"]) == (0, None)
        safety.gate_rule("BLOCK", [ATT], event={"label": "PORTSCAN", "src_ip": ATT, "dst_ip": "10.88.0.2",
                                                "rationale": "port scan: 66 ports", "secret": "x"})
        [pa] = safety.list_pending()
        assert pa["id"] == first["id"] and pa["event"]["dst_ip"] == "1.0.0.1"      # the request is the same
        assert pa["repeats"] == 1 and pa["last_seen"] >= pa["proposed_at"]
        latest = pa["latest_event"]
        assert (latest["label"], latest["src_ip"], latest["dst_ip"]) == ("PORTSCAN", ATT, "10.88.0.2")
        assert set(latest) <= set(SafetyController.EVENT_KEYS) and "secret" not in latest  # only known fields
        # a decision made meanwhile is never overwritten by a later merge
        assert safety.reject(pa["id"], "analyst") is not None
        safety.gate_rule("BLOCK", [ATT], event={"label": "PORTSCAN", "src_ip": ATT})
        decided = {p["id"]: p["status"] for p in safety.all_approvals()}
        assert decided[pa["id"]] == "rejected"


def test_a_scoped_ai_may_act_alone_only_on_traffic_to_the_protected_networks():
    s = SafetyController("autonomous", Guardrails(), MemoryStore(), ml_trusted=True, ml_scope="10.88.0.0/24")
    assert s.ml_allowed({"dst_ip": "10.88.0.2"}) and not s.ml_allowed({"dst_ip": "1.0.0.1"})
    assert not s.ml_allowed({}) and not s.ml_allowed({"dst_ip": "fd88::2"})
    # an AI rule against the protected segment is installed; one about internet traffic is not
    assert s.gate_rule("BLOCK", [ATT], ml=True, event={"label": "PORTSCAN", "src_ip": ATT, "dst_ip": "10.88.0.2"})[0]
    ok, why = s.gate_rule("BLOCK", ["10.66.0.9"], ml=True, event={"label": "DOS", "src_ip": "10.66.0.9", "dst_ip": "1.0.0.1"})
    assert not ok and why.startswith("recommendation only")
    # playbook steps from the AI: executed inside the scope, queued for a person outside it
    assert s.decide("block_source", {}, {"src_ip": ATT, "dst_ip": "10.88.0.2", "label": "PORTSCAN"})[0] == "execute"
    assert s.decide("block_source", {}, {"src_ip": "10.66.0.9", "dst_ip": "1.0.0.1", "label": "DOS"})[0] == "queue"
    # untrusted model: the scope changes nothing; supervised: everything still waits
    assert not SafetyController("autonomous", ml_trusted=False, ml_scope="10.88.0.0/24").ml_allowed({"dst_ip": "10.88.0.2"})
    sup = SafetyController("supervised", Guardrails(), MemoryStore(), ml_trusted=True, ml_scope="10.88.0.0/24")
    assert sup.decide("block_source", {}, {"src_ip": ATT, "dst_ip": "10.88.0.2", "label": "PORTSCAN"})[0] == "queue"
    # no scope: the old meaning of NGFW_ML_ENFORCE=1
    assert SafetyController("autonomous", ml_trusted=True).ml_allowed({"dst_ip": "1.0.0.1"})
