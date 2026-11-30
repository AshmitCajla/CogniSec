"""API abuse, unsafe input, Zero Trust and SOAR misuse. Each audit exploit has a regression test."""
import time

import pytest

from tests.helpers import FLOW, scan


# ------------------------------------------------------------------------ input abuse
@pytest.mark.parametrize("field", ["src_ip", "dst_ip"])
@pytest.mark.parametrize("value", ["1.2.3.4 drop ; flush ruleset", "1.2.3.4\nflush ruleset", "$(id)", "' OR 1=1--",
                                   "<script>", "../../etc/passwd", "fe80::1%eth0", "", "10.0.0.0/8"])
def test_flow_addresses_must_be_addresses(api, field, value):
    r = api.post("/api/v1/flows", json=[{**FLOW, field: value}], headers=api.tok["collector"])
    assert r.status_code == 422


@pytest.mark.parametrize("body", [
    "not json", "{}", '[{"src_ip": "1.1.1.1"}]',
    '[{"src_ip":"1.1.1.1","dst_ip":"2.2.2.2","dst_port":70000}]',
    '[{"src_ip":"1.1.1.1","dst_ip":"2.2.2.2","dst_port":1,"features":{"fwd_pkts":NaN}}]',
    '[{"src_ip":"1.1.1.1","dst_ip":"2.2.2.2","dst_port":1,"features":{"fwd_pkts":1e999}}]',
    '[{"src_ip":"1.1.1.1","dst_ip":"2.2.2.2","dst_port":1,"ts":99999999999}]',
    '[{"src_ip":"1.1.1.1","dst_ip":"2.2.2.2","dst_port":1,"packet_sizes":[1],"packet_iats_ms":[-5]}]'])
def test_malformed_bodies_are_422_not_500(api, body):
    r = api.post("/api/v1/flows", content=body, headers={**api.tok["collector"], "Content-Type": "application/json"})
    assert r.status_code == 422 and "Traceback" not in r.text


def test_validation_errors_do_not_echo_the_input(api):
    r = api.post("/api/v1/auth/token", json={"username": ["bad"], "password": {"p": "S3cret-Typed-Here"}})
    assert r.status_code == 422 and "S3cret-Typed-Here" not in r.text


def test_mismatched_sequence_lengths_are_handled(api):
    f = {**FLOW, "packet_sizes": [10, 20, 30], "packet_iats_ms": [1]}
    assert api.post("/api/v1/flows", json=[f], headers=api.tok["collector"]).status_code == 200


def test_oversized_bodies_are_refused_with_and_without_a_length(api):
    big = b"[" + b" " * (9 * 1024 * 1024) + b"]"
    h = {**api.tok["collector"], "Content-Type": "application/json"}
    assert api.post("/api/v1/flows", content=big, headers=h).status_code == 413

    def chunks():
        for _ in range(9):
            yield b" " * 1024 * 1024
    assert api.post("/api/v1/flows", content=chunks(), headers=h).status_code == 413


@pytest.mark.parametrize("rule", [{"action": "BLOCK"}, {"action": "NUKE", "src_ip": "1.1.1.1"},
                                  {"action": "BLOCK", "src_ip": "0.0.0.0/0"}, {"action": "ISOLATE", "dst_ip": "1.1.1.1"},
                                  {"action": "BLOCK", "src_ip": "1.1.1.1", "dst_port": 0},
                                  {"action": "BLOCK", "src_ip": "1.1.1.1 ; flush ruleset"}])
def test_unsafe_rules_are_refused(api, rule):
    assert api.post("/api/v1/rules", json=rule, headers=api.tok["root"]).status_code == 422
    assert api.get("/api/v1/rules", headers=api.tok["root"]).json() == []


def test_headers_cors_and_no_secret_leakage(api):
    r = api.get("/healthz", headers={"Origin": "https://evil.example"})
    assert r.headers["x-frame-options"] == "DENY" and "script-src" not in r.headers["content-security-policy"]
    assert "access-control-allow-origin" not in r.headers
    for path in ("/api/v1/auth/users", "/api/v1/auth/apikeys", "/api/v1/auth/me"):
        text = api.get(path, headers=api.tok["root"]).text
        assert "$2b$" not in text and '"hash"' not in text


def test_path_traversal_is_not_served(api):
    for p in ("/assets/../../config/policy.yaml", "/assets/%2e%2e/%2e%2e/config/policy.yaml"):
        assert "segment_matrix" not in api.get(p).text


# ------------------------------------------------------------------ zero trust and SOAR
def test_claimed_role_is_ignored_and_unknown_subjects_are_denied(api):
    api.no_limits()
    h, root = api.tok["analyst"], api.tok["root"]
    jit = {"user": "mallory", "role": "admin", "resource": "customer-db", "actions": ["admin"],
           "justification": "please"}
    acc = {"user": "mallory", "role": "admin", "device": "laptop", "resource": "payroll-app", "mfa_passed": True}
    assert api.post("/api/v1/access/jit", json=jit, headers=h).json()["status"] == "REVOKED"
    assert api.post("/api/v1/access/evaluate", json=acc, headers=h).json()["decision"] == "DENY"
    # known identity with a lower role: the claimed admin role still does not count
    api.put("/api/v1/access/identities", json={"user": "mallory", "role": "employee"}, headers=root)
    assert api.post("/api/v1/access/jit", json=jit, headers=h).json()["status"] == "REVOKED"
    # real role, but the device has no posture record
    api.put("/api/v1/access/identities", json={"user": "mallory", "role": "finance"}, headers=root)
    d = api.post("/api/v1/access/evaluate", json=acc, headers=h).json()
    assert d["decision"] == "DENY" and "no posture record" in " ".join(d["reasons"])
    api.post("/api/v1/posture", json=[{"device": "laptop", "compliant": True}], headers=h)
    d = api.post("/api/v1/access/evaluate", json=acc, headers=h).json()
    assert d["decision"] == "ALLOW"
    # trusted -> untrusted: losing compliance ends the live session
    r = api.post("/api/v1/posture", json=[{"device": "laptop", "compliant": False}], headers=h).json()
    assert r["sessions_ended"] == [d["session_id"]]


def test_unknown_jit_resource_or_grant_is_an_error_not_a_crash(api):
    h = api.tok["analyst"]
    body = {"user": "a", "resource": "nope", "actions": ["read"], "justification": "test"}
    assert api.post("/api/v1/access/jit", json=body, headers=h).status_code == 422
    assert api.post("/api/v1/access/jit/nope/approve", headers=h).status_code == 422


def test_ext_authz_ignores_identity_headers_from_untrusted_callers(api, monkeypatch):
    spoof = {"x-user": "m", "x-role": "admin", "x-mfa": "true"}
    assert api.get("/authz/git", headers=spoof).status_code == 403
    monkeypatch.setenv("NGFW_PEP_TOKEN", "p" * 32)
    assert api.get("/authz/git", headers={**spoof, "x-cs-pep-token": "wrong"}).status_code == 403
    r = api.get("/authz/git", headers={**spoof, "x-cs-pep-token": "p" * 32})
    assert r.status_code == 403 and "unknown or disabled" in r.headers["x-cs-reason"]   # believed, then denied


def pending(api, ip="10.10.1.9"):
    n = api.server.ngfw()
    n.safety.mode = "assisted"
    _, pa = n.safety.decide("isolate_internal_host", {"ttl": 60},
                            {"src_ip": ip, "dst_ip": "8.8.4.4", "label": "BOTNET_C2", "playbook_id": "PB-04"})
    return n, pa


def test_rejected_and_executed_approvals_cannot_run_again(api):
    h = api.tok["analyst"]
    n, pa = pending(api)
    assert api.post(f"/api/v1/approvals/{pa.id}/reject", headers=h).status_code == 200
    assert api.post(f"/api/v1/approvals/{pa.id}/approve", headers=h).status_code == 409
    assert n.fw.list() == []
    n, pa = pending(api, "10.10.1.10")
    assert api.post(f"/api/v1/approvals/{pa.id}/approve", headers=h).json()["status"] == "executed"
    assert api.post(f"/api/v1/approvals/{pa.id}/approve", headers=h).status_code == 409
    assert len(n.fw.list()) == 1


def test_soar_cannot_call_arbitrary_methods(api):
    n = api.server.ngfw()
    for name in ("rule", "__init__", "run", "nonexistent"):
        with pytest.raises(ValueError):
            n.soar.execute(name, {}, None, {})


def test_shadow_mode_records_but_never_enforces(api):
    n = api.server.ngfw()
    assert api.post("/api/v1/safety/mode?mode=shadow", headers=api.tok["root"]).status_code == 200
    evs = api.post("/api/v1/flows", json=scan(), headers=api.tok["collector"]).json()
    hits = [e for e in evs if e.get("detector") == "portscan"]
    assert hits and all(e["enforcement"] == "suppressed" for e in hits)
    assert n.fw.list() == [] and n.summary()["blocked"] == 0
    # shadow -> assisted: the same behaviour is now acted on
    api.post("/api/v1/safety/mode?mode=assisted", headers=api.tok["root"])
    api.post("/api/v1/flows", json=scan(), headers=api.tok["collector"])
    assert [r["src_ip"] for r in n.fw.list()] == ["203.0.113.50"]


def test_protections_respect_guardrails(api):
    n = api.server.ngfw()
    api.post("/api/v1/flows", json=scan(src="10.30.0.10"), headers=api.tok["collector"])    # protected database
    assert n.fw.list() == [] and n.summary()["suppressed"] > 0


# ------------------------------------------------------------- rules, audit, lifecycle
def test_every_admin_change_is_audited(api):
    api.no_limits()
    n, h = api.server.ngfw(), api.tok["root"]
    rid = api.post("/api/v1/rules", json={"action": "BLOCK", "src_ip": "198.51.100.9"}, headers=h).json()["rule_id"]
    api.delete(f"/api/v1/rules/{rid}", headers=h)
    for op in ("block", "unblock", "trust", "untrust"):
        assert api.post(f"/api/v1/hosts/198.51.100.8/{op}", headers=h).status_code == 200
    api.delete("/api/v1/hosts/198.51.100.8", headers=h)
    api.post("/api/v1/safety/mode?mode=shadow", headers=h)
    api.post("/api/v1/auth/users", json={"username": "bob", "password": "Good-Enough-Pass-1"}, headers=h)
    api.post("/api/v1/auth/token", json={"username": "bob", "password": "wrong"})
    actions = {r["action"] for r in n.audit.search(kind="admin", limit=500)}
    assert {"RULE_CREATED", "RULE_DELETED", "BLOCK", "UNBLOCK", "TRUST", "UNTRUST", "FORGET", "SAFETY_MODE",
            "USER_CREATE", "LOGIN_FAILED"} <= actions
    v = api.get("/api/v1/audit/verify", headers=h).json()
    assert v["valid"] and v["keyed"]
    assert "Good-Enough-Pass-1" not in open(n.audit.path).read()


def test_edit_and_rollback_restore_the_previous_rule(api):
    api.no_limits()
    h = api.tok["root"]

    def rules():
        return [(r["action"], r["src_ip"], r["ttl_seconds"])
                for r in api.get("/api/v1/rules", headers=h).json()]

    def undo():
        cid = api.get("/api/v1/firewall/changes", headers=h).json()[0]["id"]
        assert api.post(f"/api/v1/firewall/changes/{cid}/rollback", headers=h).status_code == 200
    body = {"action": "BLOCK", "src_ip": "198.51.100.20", "ttl_seconds": 600}
    rid = api.post("/api/v1/rules", json=body, headers=h).json()["rule_id"]
    new = api.put(f"/api/v1/rules/{rid}", json={**body, "action": "RATE_LIMIT"}, headers=h).json()
    assert rules() == [("RATE_LIMIT", "198.51.100.20", 600)]
    undo()
    assert rules() == [("BLOCK", "198.51.100.20", 600)]
    # a shorter expiry must really shorten it
    rid = api.get("/api/v1/rules", headers=h).json()[0]["rule_id"]
    api.put(f"/api/v1/rules/{rid}", json={**body, "ttl_seconds": 60}, headers=h)
    assert rules() == [("BLOCK", "198.51.100.20", 60)]
    rid = api.get("/api/v1/rules", headers=h).json()[0]["rule_id"]
    api.delete(f"/api/v1/rules/{rid}", headers=h)
    undo()
    assert rules() == [("BLOCK", "198.51.100.20", 60)] and new


def test_rules_expire_without_the_simulator(api):
    api.post("/api/v1/rules", json={"action": "BLOCK", "src_ip": "198.51.100.30", "ttl_seconds": 1},
             headers=api.tok["root"])
    deadline = time.time() + 10
    while api.server.state["store"]._q("SELECT 1 FROM kv WHERE ns='fw_rules'"):      # the row itself must go
        assert time.time() < deadline, "housekeeping did not run"
        time.sleep(0.5)
    assert not api.server.state["sim"].running


def test_readiness_reports_enforcement_failure_and_recovery(api):
    n = api.server.ngfw()

    def wait(code):
        deadline = time.time() + 10
        while api.get("/readyz").status_code != code:
            assert time.time() < deadline, api.get("/readyz").text
            time.sleep(0.3)
    wait(200)
    real, n.store.hvals = n.store.hvals, lambda ns: (_ for _ in ()).throw(ConnectionError("down"))
    wait(503)
    n.store.hvals = real
    wait(200)


def test_csv_export_neutralises_formulas(api):
    n = api.server.ngfw()
    n.record_admin("=HYPERLINK(1)", "X", "\t=cmd")
    r = api.get("/api/v1/audit/export?format=csv", headers=api.tok["root"])
    assert r.status_code == 200 and ",=HYPERLINK" not in r.text and "'=HYPERLINK" in r.text
