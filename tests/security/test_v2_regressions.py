"""One test for each problem reproduced in docs/V2_ENGINEERING_AUDIT.md."""
import http.server
import json
import threading
import time

import pandas as pd
import pytest

from ngfw.dataplane.flowtracker import HANDSHAKE_S, FlowTracker, Packet
from ngfw.dataplane.inline import InlineEngine
from ngfw.dataplane.sender import Sender
from ngfw.firewall.enforcer import Enforcer
from ngfw.firewall.hosts import HostRegistry
from ngfw.firewall.protections import ProtectionConfig, ProtectionEngine
from ngfw.soar.safety import Guardrails, SafetyController
from ngfw.state.store import MemoryStore, SQLiteStore
from ngfw.zerotrust.pdp import AccessRequest, PolicyDecisionPoint, PolicyError
from ngfw.zerotrust.ueba import UEBA

SRC = "10.0.0.5"
POLICY = "config/policy.yaml"


def engine(**kw):
    return InlineEngine(enforcer=Enforcer(), safety=SafetyController("assisted", Guardrails()),
                        protection=ProtectionEngine(ProtectionConfig()), **kw)


def session(e, ts, dst, port, sport, src=SRC, rtt=0.02, data=500):
    """A complete, successful connection. Returns the number of packets dropped."""
    c = dict(src=src, dst=dst, sport=sport, dport=port, proto="tcp")
    s = dict(src=dst, dst=src, sport=port, dport=sport, proto="tcp")
    steps = [Packet(ts, length=60, syn=True, payload=0, **c),
             Packet(ts + rtt, length=60, syn=True, ack=True, payload=0, **s),
             Packet(ts + rtt, length=52, ack=True, payload=0, **c),
             Packet(ts + rtt, length=52 + data, ack=True, psh=True, payload=data, **c),
             Packet(ts + 2 * rtt, length=1452, ack=True, psh=True, payload=1400, **s),
             Packet(ts + 2 * rtt, length=52, ack=True, fin=True, payload=0, **c),
             Packet(ts + 3 * rtt, length=52, ack=True, fin=True, payload=0, **s)]
    return sum(e.on_packet(p) == "DROP" for p in steps)


def syn(ts, port, dst="10.0.1.1", sport=None, src=SRC):
    return Packet(ts, src, dst, sport or 20000 + port, port, "tcp", 60, syn=True, payload=0)


def rst(ts, port, dst="10.0.1.1", sport=None, src=SRC):
    return Packet(ts, dst, src, port, sport or 20000 + port, "tcp", 40, rst=True, ack=True, payload=0)


# ------------------------------------------------------------------ V1, V2: inline false blocks
def test_v1_busy_browsing_is_never_blocked():
    e = engine()
    assert sum(session(e, 1000 + i * 0.05, f"93.184.{i % 250}.7", 443, 40000 + i) for i in range(300)) == 0
    assert e.fw.list() == []


def test_v1_opening_many_sites_at_once_is_not_a_scan():
    """Forty handshakes in progress at the same moment, as when a browser restores its tabs."""
    e, t0 = engine(), 1000.0
    for i in range(40):
        assert e.on_packet(syn(t0 + i / 1e3, 443, f"93.184.216.{i + 1}", 40000 + i)) == "ACCEPT"
    for i in range(40):
        kw = dict(src=f"93.184.216.{i + 1}", dst=SRC, sport=443, dport=40000 + i)
        e.on_packet(Packet(t0 + 0.2, length=60, proto="tcp", syn=True, ack=True, payload=0, **kw))
        e.on_packet(Packet(t0 + 0.21, SRC, kw["src"], 40000 + i, 443, "tcp", 52, ack=True, payload=0))
    e.housekeeping(t0 + HANDSHAKE_S + 1)
    assert e.fw.list() == []


def test_v2_many_successful_connections_are_not_a_syn_flood():
    e = engine()
    assert sum(session(e, 1000 + i * 0.08, "10.0.1.1", 443, 40000 + i) for i in range(300)) == 0
    assert e.fw.list() == []


def test_one_direction_only_sensor_does_not_see_scans():
    """With only the client's packets visible, sending data still proves the connection opened."""
    e = engine()
    for i in range(60):
        dst, t = f"93.184.216.{i + 1}", 1000 + i * 0.05
        e.on_packet(syn(t, 443, dst, 40000 + i))
        e.on_packet(Packet(t + .05, SRC, dst, 40000 + i, 443, "tcp", 552, ack=True, psh=True, payload=500))
    e.housekeeping(1010.0)
    assert e.fw.list() == []


# ------------------------------------------------------------------ real attacks are still caught
def blocked(e):
    return [(r["action"], r["src_ip"]) for r in e.fw.list()]


def test_vertical_scan_is_blocked_at_once():
    e = engine()
    assert [e.on_packet(syn(1000 + p / 100, p)) for p in range(1, 30)].count("DROP") > 0
    assert blocked(e) == [("BLOCK", SRC)]


def test_refused_horizontal_scan_is_blocked():
    e = engine()
    for i in range(20):
        dst = f"10.0.1.{i + 1}"
        e.on_packet(syn(1000 + i / 10, 445, dst))
        e.on_packet(rst(1000 + i / 10 + .001, 445, dst))
    assert blocked(e) == [("BLOCK", SRC)]


def test_unanswered_horizontal_scan_is_blocked_by_housekeeping_alone():
    e = engine()
    for i in range(20):
        e.on_packet(syn(1000 + i / 10, 445, f"10.0.1.{i + 1}"))
    assert blocked(e) == []
    e.housekeeping(1002 + HANDSHAKE_S)
    assert blocked(e) == [("BLOCK", SRC)]


@pytest.mark.parametrize("answered", [True, False], ids=["syn-ack", "silent"])
def test_syn_flood_is_blocked(answered):
    e = engine()
    for i in range(150):
        e.on_packet(syn(1000 + i / 100, 80, sport=30000 + i))
        if answered:
            e.on_packet(Packet(1000 + i / 100, "10.0.1.1", SRC, 80, 30000 + i, "tcp", 60, syn=True, ack=True, payload=0))
    e.housekeeping(1001.5 + HANDSHAKE_S)
    assert blocked(e) == [("BLOCK", SRC)]


def test_the_victims_replies_are_not_dropped_or_blamed():
    e = engine()
    for p in range(1, 40):
        e.on_packet(syn(1000 + p / 100, p))
        assert e.on_packet(rst(1000 + p / 100 + .001, p)) == "ACCEPT"
    assert blocked(e) == [("BLOCK", SRC)]


def test_handshake_memory_is_bounded_and_forgetting_blames_nobody(monkeypatch):
    monkeypatch.setattr("ngfw.dataplane.flowtracker.MAX_HANDSHAKES", 50)
    e = engine()
    for i in range(500):
        e.on_packet(syn(1000 + i / 1e4, 80, sport=30000 + i, src=f"172.16.{i // 250}.{i % 250 + 1}"))
    assert len(e.tracker._handshakes) == 50
    assert sum(len(s.pending) for s in e.protect._src.values()) == 50
    e.housekeeping(1010.0)
    assert blocked(e) == [] and not any(s.pending for s in e.protect._src.values())
    assert sum(len(s.probes) for s in e.protect._src.values()) == 50    # forgotten ones are not counted


def test_port_counts_never_leak():
    e = ProtectionEngine(ProtectionConfig())
    for i in range(3000):
        e.attempt((SRC, i), SRC, "10.0.1.1", 80 + i % 5, 1000 + i / 10)
        e.resolve((SRC, i), SRC, ("refused", "established", "half_open")[i % 3], 1000 + i / 10)
    e.attempt((SRC, "x"), SRC, "10.0.1.2", 80, 99999.0)
    assert {d: dict(c) for d, c in e._src[SRC].ports.items()} == {"10.0.1.2": {80: 1}}


# ------------------------------------------------------------------ V3: login rules
def flow(port, bytes_=3000, **kw):
    return dict({"proto_tcp": 1, "fwd_pkts": 10, "bwd_pkts": 10, "fwd_bytes": bytes_ / 2, "bwd_bytes": bytes_ / 2,
                 "syn_cnt": 1, "ack_cnt": 9}, **kw)


@pytest.mark.parametrize("port", [5432, 3306, 6379, 389, 445])
def test_v3_pooled_service_connections_are_not_blocked(port):
    e = ProtectionEngine(ProtectionConfig())
    got = [e.check(SRC, "10.0.1.1", port, flow(port), ts=1000 + i / 4, outcome="established") for i in range(400)]
    assert {v.action for v in got if v} <= {"MONITOR"}


def test_v3_long_ssh_sessions_are_not_brute_force_but_short_ones_are():
    for size, hit in ((50_000, False), (3000, True)):
        e = ProtectionEngine(ProtectionConfig())
        got = [e.check(SRC, "10.0.1.1", 22, flow(22, size), ts=1000 + i, outcome="established") for i in range(20)]
        assert any(v and v.detector == "bruteforce" for v in got) == hit


def test_answered_dns_is_not_a_udp_flood_but_unanswered_udp_is():
    for outcome, hit in (("answered", False), ("one_way", True)):
        e = ProtectionEngine(ProtectionConfig())
        f = {"proto_udp": 1, "fwd_pkts": 1, "bwd_pkts": int(not hit), "fwd_bytes": 70}
        got = [e.check(SRC, "10.0.1.1", 53, f, ts=1000 + i / 100, outcome=outcome) for i in range(500)]
        assert any(got) == hit


# ------------------------------------------------------------------ V4, V13: trusted devices
def test_v4_inline_mode_never_blocks_a_trusted_device():
    e = engine(trusted=lambda ip: ip == SRC)
    assert all(e.on_packet(syn(1000 + p / 100, p)) == "ACCEPT" for p in range(1, 200))
    e.housekeeping(1010.0)
    assert blocked(e) == []
    for p in range(1, 30):          # somebody else is still blocked
        e.on_packet(syn(1020 + p / 100, p, src="10.0.0.6"))
    assert blocked(e) == [("BLOCK", "10.0.0.6")]


def test_v13_no_automated_action_touches_a_trusted_device():
    from ngfw.soar.playbooks import PLAYBOOKS, SOAREngine
    store = MemoryStore()
    hosts = HostRegistry(store=store)
    hosts.trust("10.10.1.5")
    fw, safety = Enforcer(store=store), SafetyController("autonomous", Guardrails(), store)
    safety.trusted = hosts.is_trusted
    for pb in PLAYBOOKS:
        SOAREngine(fw, None, None, safety).run(pb, {"label": pb.triggers[0], "confidence": .99, "user": "-",
                                                    "src_ip": "10.10.1.5", "dst_ip": "8.8.4.4"})
    assert not [r for r in fw.list() if r["src_ip"] == "10.10.1.5"]
    assert safety.gate_rule("BLOCK", ["10.10.1.5"])[0] is False
    assert safety.gate_rule("BLOCK", ["10.10.1.6"])[0] is True


# ------------------------------------------------------------------ V5, V11, V12: Zero Trust
def pdp_with_session(monkeypatch=None):
    pdp = PolicyDecisionPoint(POLICY, UEBA(), store=MemoryStore(), strict=True)
    pdp.set_identity("asha", "developer" if "developer" in pdp.policy["roles"] else next(iter(pdp.policy["roles"])))
    pdp.set_posture("lap1", True)
    for name, r in pdp.policy["resources"].items():
        d = pdp.evaluate(AccessRequest("asha", "", "lap1", name, r["actions"][0], mfa_passed=True))
        if d.decision == "ALLOW" and pdp.policy["risk_thresholds"][r["sensitivity"]]["deny"] < 84:
            return pdp, name, r
    raise AssertionError("no resource is open to the test role")


@pytest.mark.parametrize("validated", [False, True])
def test_v5_only_a_validated_model_can_end_sessions(validated):
    pdp, _, _ = pdp_with_session()
    before = pdp.ueba.risk("asha")
    for _ in range(5):
        pdp.ueba.observe_flow("asha", ts=time.time(), bytes_out=500, dst="1.1.1.1", device="lap1", threat_score=.999,
                              trusted_score=validated)
    assert bool(pdp.reevaluate_sessions()) == validated
    assert pdp.ueba.profile("asha").n == 0          # suspicious traffic is not learned as normal either way
    if not validated:
        assert pdp.ueba.risk("asha") <= before


def test_v11_nobody_approves_a_request_they_made():
    pdp = PolicyDecisionPoint(POLICY, UEBA(), store=MemoryStore(), strict=True)
    name, res = next((k, v) for k, v in pdp.policy["resources"].items() if v.get("jit_only"))
    pdp.set_identity("ravi", res["roles"][0])
    pdp.ueba.profile("ravi").failed_auth = 5
    g = pdp.request_jit("ravi", "", name, [res["actions"][0]], "needed", 10, requested_by="analyst1")
    assert g.status == "PENDING"
    for who in ("analyst1", "ravi"):
        with pytest.raises(PolicyError, match="own request"):
            pdp.approve_jit(g.grant_id, who)
    assert pdp.approve_jit(g.grant_id, "analyst2").status == "APPROVED"


def test_v11_the_api_records_the_requester(api):
    name, res = next((k, v) for k, v in api.server.ngfw().pdp.policy["resources"].items() if v.get("jit_only"))
    n = api.server.ngfw()
    n.pdp.set_identity("ravi", res["roles"][0])
    n.ueba.profile("ravi").failed_auth = 5
    body = {"user": "ravi", "resource": name, "actions": [res["actions"][0]], "justification": "needed"}
    g = api.post("/api/v1/access/jit", json=body, headers=api.tok["analyst"]).json()
    assert g["status"] == "PENDING" and g["requested_by"] == "analyst"
    url = f"/api/v1/access/jit/{g['grant_id']}/approve"
    assert api.post(url, headers=api.tok["analyst"]).status_code == 422
    assert api.post(url, headers=api.tok["root"]).status_code == 200


def test_v12_old_posture_is_not_trusted(monkeypatch):
    pdp = PolicyDecisionPoint(POLICY, UEBA(), store=MemoryStore(), strict=True)
    pdp.set_posture("lap1", True)
    assert pdp._posture("lap1")["compliant"]
    rec = pdp.store.hget("zt_posture", "lap1")
    pdp.store.hset("zt_posture", "lap1", {**rec, "ts": time.time() - pdp.posture_max_age - 1})
    pdp.load()
    assert pdp._posture("lap1") == {"compliant": False, "issue": "posture record is out of date"}
    pdp.sessions["s-1"] = {"user": "asha", "device": "lap1", "sensitivity": "high", "expires": time.time() + 999}
    pdp.store.hset("zt_sessions", "s-1", {"session_id": "s-1", **pdp.sessions["s-1"]})
    assert "out of date" in pdp.reevaluate_sessions()[0]["reason"]
    monkeypatch.setenv("NGFW_POSTURE_MAX_AGE", "0")
    with pytest.raises(PolicyError):
        PolicyDecisionPoint(POLICY)


# ------------------------------------------------------------------ V6, V10: restore
@pytest.fixture
def backed_up(tmp_path):
    from ngfw import backup
    from ngfw.audit import AuditLog
    state, log = str(tmp_path / "s.db"), str(tmp_path / "a.jsonl")
    st, audit = SQLiteStore(state), AuditLog(log)
    audit.append({"type": "x"})
    for ns in ("sessions", "zt_sessions", "zt_grants", "users"):
        st.hset(ns, "k", {"id": "k", "user": "u"})
    return st, state, log, lambda: backup.create(st, audit, POLICY, str(tmp_path / "b")), backup


def test_v6_v10_restore_keeps_the_emergency_stop_and_ends_access(backed_up):
    st, state, log, create, backup = backed_up
    path = create()
    st.hset("settings", "enforcement", {"suspended": True})
    assert backup.restore(path, state, log)["emergency_stop"] is True
    new = SQLiteStore(state)
    assert new.hget("settings", "enforcement") == {"suspended": True}
    assert [new.hvals(ns) for ns in ("sessions", "zt_sessions", "zt_grants")] == [[], [], []]
    assert new.hget("users", "k")           # accounts themselves are restored


def test_v6_restore_does_not_turn_the_stop_on_by_itself(backed_up):
    _, state, log, create, backup = backed_up
    assert backup.restore(create(), state, log)["emergency_stop"] is False
    assert SQLiteStore(state).hget("settings", "enforcement") is None


def test_v6_a_stop_in_the_backup_is_also_kept(backed_up):
    st, state, log, create, backup = backed_up
    st.hset("settings", "enforcement", {"suspended": True})
    path = create()
    st.hset("settings", "enforcement", {"suspended": False})
    backup.restore(path, state, log)
    assert SQLiteStore(state).hget("settings", "enforcement") == {"suspended": True}


def test_v6_unreadable_current_state_counts_as_stopped(backed_up):
    st, state, log, create, backup = backed_up
    path = create()
    st._db.close()
    for suffix in ("-wal", "-shm"):
        try:
            import os
            os.unlink(state + suffix)
        except FileNotFoundError:
            pass
    with open(state, "wb") as f:
        f.write(b"not a database" * 500)
    assert backup.restore(path, state, log)["emergency_stop"] is True
    assert SQLiteStore(state).hget("settings", "enforcement") == {"suspended": True}


# ------------------------------------------------------------------ V8, V9: delivery
class Api:
    """A stand-in API whose behaviour each test controls."""

    def __init__(self, port=0):
        self.status, self.delay, self.bodies = 200, 0.0, []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                time.sleep(outer.delay)
                code = outer.status(self.path, body) if callable(outer.status) else outer.status
                if code == 200:
                    outer.bodies.append((self.path, body))
                self.send_response(code)
                self.end_headers()

            def log_message(self, *a):
                pass
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
        self.url = f"http://127.0.0.1:{self.srv.server_port}/api/v1/flows"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def flows(self):
        return [f["n"] for p, b in self.bodies if p.endswith("/flows") for f in b]

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def until(cond, seconds=15):
    end = time.time() + seconds
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


def test_v8_a_slow_api_never_delays_packets():
    api = Api()
    api.delay = 2.0
    s = Sender(api.url, "inline", batch=2, interval=0.05)
    e, worst = engine(on_flow=s), 0.0
    for i in range(50):
        t = time.perf_counter()
        session(e, 1000 + i, "10.0.1.1", 443, 41000 + i)
        worst = max(worst, time.perf_counter() - t)
    assert worst < 0.5
    s.stopping.set()
    api.close()


def test_v9_flows_survive_an_api_outage():
    api = Api()
    port = api.srv.server_port
    url = api.url
    api.close()
    s = Sender(url, "inline", batch=10, interval=0.05, timeout=1)
    for n in range(95):
        s.submit({"n": n})
    time.sleep(0.5)
    assert s.counts["flows_sent"] == 0 and s.counts["flows_lost"] == 0
    api = Api(port)
    assert until(lambda: len(api.flows()) == 95)
    assert sorted(api.flows()) == list(range(95))
    s.close()
    api.close()


def test_v9_losses_are_counted_and_reported():
    api = Api()
    api.status = 503
    s = Sender(api.url, "inline", batch=5, max_queue=20, interval=0.05, report_every=0.1)
    for n in range(100):
        s.submit({"n": n})
    assert until(lambda: s.counts["flows_lost"] >= 75)
    api.status = 200
    assert until(lambda: any(p.endswith("/report") and b["stats"]["flows_lost"] >= 75 for p, b in api.bodies))
    assert s.counts["flows_lost"] + s.counts["flows_sent"] + len(s.flows) == 100
    s.close()
    api.close()


def test_one_bad_record_does_not_lose_the_batch():
    api = Api()
    api.status = lambda path, body: 422 if path.endswith("/flows") and any(f["n"] == 7 for f in body) else 200
    s = Sender(api.url, "inline", batch=20, interval=0.05)
    for n in range(20):
        s.submit({"n": n})
    assert until(lambda: s.counts["flows_sent"] == 19 and s.counts["flows_refused"] == 1)
    assert sorted(api.flows()) == [n for n in range(20) if n != 7]
    s.close()
    api.close()


# ------------------------------------------------------------------ V14: labels
def test_v14_unknown_labels_are_refused(tmp_path):
    from ngfw.data.loaders import CIC_LABELS, UnknownLabel, _norm_label, load_unsw
    assert all(_norm_label(k) == v for k, v in CIC_LABELS.items())
    for bad in ("Botnet Ares", "SSH-Patator - Attempted", "", "Label", "nan"):
        with pytest.raises(UnknownLabel):
            _norm_label(bad)
    base = {"dur": [1], "spkts": [2], "dpkts": [2], "sbytes": [9], "dbytes": [9], "proto": ["tcp"],
            "synack": [0.1]}
    cases = {"unknown": ("Novel", 1, UnknownLabel), "blank attack": (None, 1, UnknownLabel),
             "attack marked normal": ("DoS", 0, UnknownLabel), "ok": ("DoS", 1, None), "normal": (None, 0, None)}
    for name, (cat, flag, err) in cases.items():
        p = str(tmp_path / f"{name}.csv")
        pd.DataFrame({**base, "attack_cat": [cat], "label": [flag]}).to_csv(p, index=False)
        if err:
            with pytest.raises(err):
                load_unsw(p)
        else:
            assert load_unsw(p)[0]["label"][0] == ("DOS" if cat else "BENIGN")


# ------------------------------------------------------------------ V17, V18: audit and visibility
def test_v17_inline_decisions_are_reported_once_including_shadow_mode():
    for mode, want in (("assisted", "simulated"), ("shadow", "suppressed")):
        seen = []
        e = InlineEngine(enforcer=Enforcer(), safety=SafetyController(mode, Guardrails()), on_event=seen.append)
        for p in range(1, 60):
            e.on_packet(syn(1000 + p / 100, p))
        assert [(d["src_ip"], d["action"], d["enforcement"]) for d in seen] == [(SRC, "BLOCK", want)]


def report(**kw):
    ev = {"ts": time.time(), "src_ip": "198.51.100.9", "action": "BLOCK", "label": "PORTSCAN",
          "detector": "portscan", "reason": "port scan", "enforcement": "enforced", "rule_id": "r-0123abcd"}
    return {"sensor": "gw-inline", "kind": "inline", "stats": {"packets": 10, "uninspected_icmp": 3},
            "events": [ev], **kw}


def test_v17_v18_sensor_reports_are_audited_and_shown(api):
    h = api.tok["collector"]
    assert api.post("/api/v1/sensor/report", json=report(), headers=h).json() == {"accepted": 1}
    evs = api.get("/api/v1/events", headers=api.tok["viewer"]).json()
    assert any(e["src_ip"] == "198.51.100.9" and e["enforcement"] == "enforced" for e in evs if e.get("src_ip"))
    assert any(e.get("label") == "UNINSPECTED" and "3 icmp" in e["rationale"] for e in evs)
    s = api.get("/api/v1/sensors", headers=api.tok["viewer"]).json()[0]
    assert s["sensor"] == "gw-inline" and s["stale"] is False
    text = open(api.server.AUDIT).read()
    assert "inline protection" in text and "UNINSPECTED" in text
    lost = report(events=[], stats={"packets": 20, "flows_lost": 4})
    assert api.post("/api/v1/sensor/report", json=lost, headers=h).status_code == 200
    assert "SENSOR_DATA_LOST" in open(api.server.AUDIT).read()
    assert api.get("/api/v1/rules", headers=api.tok["viewer"]).json() == []      # a report changes no rules


@pytest.mark.parametrize("bad", [
    {"sensor": "a b"}, {"sensor": "x" * 65}, {"kind": "other"}, {"stats": {"X;": 1}}, {"stats": {"a": -1}},
    {"stats": {f"k_{chr(97 + i // 26)}{chr(97 + i % 26)}": 1 for i in range(41)}}, {"kind": "capture"},
    {"events": [{"ts": 1}]}], ids=str)
def test_bad_sensor_reports_are_refused(api, bad):
    assert api.post("/api/v1/sensor/report", json=report(**bad), headers=api.tok["collector"]).status_code == 422


def test_people_cannot_forge_sensor_reports(api):
    for who in ("viewer", "analyst", "root"):
        assert api.post("/api/v1/sensor/report", json=report(), headers=api.tok[who]).status_code == 403
    assert api.post("/api/v1/sensor/report", json=report()).status_code == 401


def test_v18_every_uninspected_packet_has_a_reason():
    pytest.importorskip("scapy")
    from scapy.all import ICMP, IP, TCP, UDP, ICMPv6EchoRequest, IPv6, IPv6ExtHdrFragment, Raw

    from ngfw.dataplane.packet import decode

    def classify(p):
        return decode(bytes(p))[:2]
    a, b = dict(src="10.0.0.1", dst="10.0.0.2"), dict(src="fd00::1", dst="fd00::2")
    raw = {"icmp": bytes(IP(**a) / ICMP()), "fragment": bytes(IP(**a, frag=10, proto=6) / Raw(b"x" * 40)),
           "other_protocol": bytes(IP(**a, proto=47) / Raw(b"x" * 40))}
    for why, data in raw.items():
        assert classify(IP(data)) == (None, why)
    assert classify(IPv6(bytes(IPv6(**b) / ICMPv6EchoRequest())))[1] == "icmp"
    frag = IPv6(**b) / IPv6ExtHdrFragment(offset=100, nh=6) / Raw(b"x" * 40)
    assert classify(IPv6(bytes(frag)))[1] == "fragment"
    # a TCP header quoted inside an ICMP error is not a connection
    quoted = IP(bytes(IP(**a) / ICMP(type=3) / IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=5, dport=6)))
    assert classify(quoted) == (None, "icmp")
    for pkt in (IP(bytes(IP(**a) / TCP(flags="PA") / Raw(b"x" * 33))),
                IPv6(bytes(IPv6(**b) / TCP(flags="PA") / Raw(b"x" * 33))),
                IP(bytes(IP(**a) / UDP(sport=1, dport=9) / Raw(b"x" * 33)))):
        assert classify(pkt)[0].payload == 33


# ------------------------------------------------------------------ V19: slow scans and DNS
@pytest.mark.parametrize("gap", [0.1, 1.0, 30.0, 600.0, 3600.0])
@pytest.mark.parametrize("outcome", ["refused", "unanswered", "half_open"])
def test_v19_scans_are_detected_at_any_speed(gap, outcome):
    e = ProtectionEngine(ProtectionConfig())
    got = [e.check(SRC, "10.0.1.1", 1000 + i, flow(0), ts=1000 + i * gap, outcome=outcome) for i in range(40)]
    hits = [v for v in got if v]
    assert hits and hits[0].label == "PORTSCAN"
    if gap >= 1:
        assert {v.action for v in hits} == {"MONITOR"}      # alert only, unless configured otherwise


def test_v19_normal_failures_are_not_a_slow_scan():
    e = ProtectionEngine(ProtectionConfig())
    for i in range(2000):           # one dead server, retried again and again
        assert e.check(SRC, "10.0.1.1", 9999, flow(0), ts=1000 + i * 20, outcome="unanswered") is None
    for i in range(2000):           # one new target in three fails
        o = "unanswered" if i % 3 == 0 else "established"
        assert e.check("10.0.0.9", f"10.{i // 250}.{i % 250}.1", 443, flow(443), ts=1000 + i * 5, outcome=o) is None


@pytest.mark.parametrize("gap", [0.5, 5.0, 600.0])
def test_udp_scans_are_alerted_at_any_speed_but_normal_one_way_udp_is_not(gap):
    f = {"proto_udp": 1, "fwd_pkts": 1}
    e = ProtectionEngine(ProtectionConfig())
    got = [e.check(SRC, "10.0.1.1", 1000 + i, f, ts=1000 + i * gap, outcome="one_way") for i in range(30)]
    assert [v.detector for v in got if v][:1] == ["slow_scan"] and {v.action for v in got if v} == {"MONITOR"}
    for i in range(200):        # log forwarding to one server, and multicast discovery
        for dst, port in (("10.0.1.9", 514), (f"239.255.255.{i}", 1900 + i), ("10.0.0.255", 137 + i), ("ff02::fb", 5353 + i)):
            v = e.check("10.0.0.77", dst, port, f, ts=1000 + i * 60, outcome="one_way")
            assert v is None, (dst, v)


def test_v19_known_limit_mixing_in_new_successes_evades():
    """A real limit, recorded so that nobody claims otherwise."""
    e = ProtectionEngine(ProtectionConfig())
    for i in range(400):
        o = "refused" if i % 2 else "established"
        assert e.check(SRC, f"10.0.{i // 250}.{i % 250}", 80, flow(80), ts=1000 + i * 30, outcome=o) is None


def test_slow_scan_can_block_when_configured_and_bad_settings_stop_startup():
    c = ProtectionConfig.from_env({"NGFW_PROT_SLOW_SCAN_ACTION": "block"})
    e = ProtectionEngine(c)
    got = [e.check(SRC, "10.0.1.1", 1000 + i, flow(0), ts=1000 + i * 60, outcome="refused") for i in range(20)]
    assert [v.action for v in got if v] == ["BLOCK"]
    for bad in ({"NGFW_PROT_SLOW_SCAN_ACTION": "ISOLATE"}, {"NGFW_PROT_WINDOW_S": "nan"},
                {"NGFW_PROT_SCAN_DISTINCT_PORTS": "0"}, {"NGFW_PROT_SYN_FLOOD_COUNT": "lots"}):
        with pytest.raises(ValueError):
            ProtectionConfig.from_env(bad)


def test_dns_tunnel_alerts_but_normal_dns_does_not():
    import base64
    import hashlib
    e = ProtectionEngine(ProtectionConfig())
    f = {"proto_udp": 1, "fwd_pkts": 1, "bwd_pkts": 1}
    names = [f"{base64.b32encode(hashlib.sha256(bytes([i])).digest()).decode()[:40]}.t.example.com" for i in range(80)]
    got = [e.check(SRC, "10.0.0.53", 53, f, ts=1000 + i / 2, outcome="answered", dns_query=n)
           for i, n in enumerate(names)]
    assert [(v.action, v.label) for v in got if v] == [("MONITOR", "DNS_TUNNEL")]
    for i in range(500):
        n = ["www.example.com", "cdn7.static.example.net", f"img{i}.example.org"][i % 3]
        assert e.check("10.0.0.8", "10.0.0.53", 53, f, ts=1000 + i / 20, outcome="answered", dns_query=n) is None


@pytest.mark.parametrize("data", [b"", b"\x00" * 11, b"\x00" * 5 + b"\x01" + b"\x00" * 6 + b"\xc0\x0c" * 10,
                                  b"\x00" * 5 + b"\x01" + b"\x00" * 6 + b"\x3fabc", b"\xff" * 300])
def test_malformed_dns_is_ignored(data):
    from ngfw.dataplane.packet import dns_name
    assert dns_name(data) is None


def test_dns_name_is_parsed_and_made_safe():
    from ngfw.dataplane.packet import dns_name
    head = b"\x12\x34\x01\x00\x00\x01" + b"\x00" * 6
    assert dns_name(head + b"\x03www\x07example\x03com\x00\x00\x01\x00\x01") == "www.example.com"
    assert dns_name(head + b"\x05a\n<.b\x03com\x00\x00\x01\x00\x01") == "a?<?b.com"


# ------------------------------------------------------------------ V21: one extractor
def outcomes(*packets, idle=500.0):
    t = FlowTracker()
    done = [f for f in (t.observe(p)[1] for p in packets) if f]
    return [f["outcome"] for f in done + t.prune_idle(idle)]


def test_flow_outcomes():
    sa = Packet(1.1, "10.0.1.1", SRC, 80, 20080, "tcp", 60, syn=True, ack=True, payload=0)
    ack = Packet(1.2, SRC, "10.0.1.1", 20080, 80, "tcp", 52, ack=True, payload=0)
    data = Packet(1.3, SRC, "10.0.1.1", 20080, 80, "tcp", 152, ack=True, payload=100)
    assert outcomes(syn(1, 80)) == ["unanswered"]
    assert outcomes(syn(1, 80), rst(1.1, 80)) == ["refused"]
    assert outcomes(syn(1, 80), sa) == ["half_open"]
    assert outcomes(syn(1, 80), sa, ack) == ["empty"]
    assert outcomes(syn(1, 80), sa, ack, data) == ["established"]
    assert outcomes(Packet(1, SRC, "10.0.1.1", 5, 53, "udp", 60)) == ["one_way"]
    assert outcomes(Packet(1, SRC, "10.0.1.1", 5, 53, "udp", 60),
                    Packet(1.1, "10.0.1.1", SRC, 53, 5, "udp", 90)) == ["answered"]
