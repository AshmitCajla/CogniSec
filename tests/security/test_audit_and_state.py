"""Audit tampering, durable state and the safety controller, without the web layer."""
import json
import multiprocessing
import os
import stat

import pytest

from ngfw.audit import AuditLog
from ngfw.state.store import SQLiteStore

KEY = "k" * 40


def make(path, n=5, key=KEY):
    log = AuditLog(str(path), key=key)
    for i in range(n):
        log.append({"i": i, "value": 1.5, "nested": {"b": 1, "a": 2}})
    return log


def lines(p):
    return open(p).read().splitlines(True)


@pytest.mark.parametrize("tamper", ["edit", "delete", "reorder", "truncate", "garbage", "no_head", "edit_head"])
def test_tampering_is_detected(tmp_path, tamper):
    p = tmp_path / "a.jsonl"
    make(p)
    assert AuditLog.verify(str(p), KEY)["valid"]
    ls = lines(p)
    if tamper == "edit":
        ls[2] = ls[2].replace('"i": 2', '"i": 9')
    elif tamper == "delete":
        del ls[2]
    elif tamper == "reorder":
        ls[1], ls[2] = ls[2], ls[1]
    elif tamper == "truncate":
        ls = ls[:-2]
    elif tamper == "garbage":
        ls[3] = "not json\n"
    open(p, "w").writelines(ls)
    head = str(p) + ".head"
    if tamper == "no_head":
        os.remove(head)
    if tamper == "edit_head":
        h = json.load(open(head))
        json.dump({**h, "count": 3}, open(head, "w"))
    v = AuditLog.verify(str(p), KEY)
    assert not v["valid"] and v["reason"]


def test_full_rewrite_without_the_key_is_detected(tmp_path):
    p = tmp_path / "a.jsonl"
    make(p)
    for f in (p, str(p) + ".head"):
        os.remove(f)
    make(p, key="")                                     # attacker rebuilds a consistent unkeyed chain
    assert AuditLog.verify(str(p), "")["valid"]
    assert not AuditLog.verify(str(p), KEY)["valid"]


def test_restart_continues_chain_and_survives_a_torn_write(tmp_path):
    p = tmp_path / "a.jsonl"
    make(p)
    with open(p, "a") as f:
        f.write('{"prev": "abc", "ha')                   # crash partway through a write
    log = make(p, 2)
    v = AuditLog.verify(str(p), KEY)
    assert v["valid"] and v["records_checked"] == 7 == log.count
    assert any(".torn-" in f for f in os.listdir(tmp_path))
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600


def _write(path, who):
    log = AuditLog(path, key=KEY)
    for i in range(40):
        log.append({"who": who, "i": i})


def test_parallel_processes_do_not_fork_the_chain(tmp_path):
    p = str(tmp_path / "a.jsonl")
    ctx = multiprocessing.get_context("spawn")
    ps = [ctx.Process(target=_write, args=(p, w)) for w in range(3)]
    [x.start() for x in ps], [x.join() for x in ps]
    assert [x.exitcode for x in ps] == [0, 0, 0]
    v = AuditLog.verify(p, KEY)
    assert v["valid"] and v["records_checked"] == 120


def test_sqlite_survives_restart_is_private_and_backs_up(tmp_path):
    p = str(tmp_path / "d" / "s.db")
    s = SQLiteStore(p)
    s.hset("ns", "'; DROP TABLE kv;--", {"v": 1})
    s.hset("ns", "gone", {"v": 2}, ttl=-1)
    assert s.incr("c", "k", 2) == 2 and s.incr("c", "k") == 3
    s.backup(str(tmp_path / "b.db"))
    for path in (p, str(tmp_path / "b.db")):
        again = SQLiteStore(path)
        assert again.hvals("ns") == [{"v": 1}] and again.counters("c") == {"k": 3}
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert s.expire_due("ns") == 1
    with pytest.raises(FileExistsError):                 # never overwrite an existing backup
        s.backup(str(tmp_path / "b.db"))


def test_rules_trust_and_zero_trust_state_survive_restart(tmp_path):
    from ngfw.firewall.enforcer import Enforcer, Rule
    from ngfw.firewall.hosts import HostRegistry
    from ngfw.zerotrust.pdp import PolicyDecisionPoint
    policy = os.path.join(os.path.dirname(__file__), "..", "..", "config", "policy.yaml")
    p = str(tmp_path / "s.db")
    s = SQLiteStore(p)
    Enforcer(store=s).add(Rule("BLOCK", src_ip="192.0.2.1", ttl_seconds=None))
    HostRegistry(store=s).trust("192.0.2.2")
    a = PolicyDecisionPoint(policy, store=s, strict=True)
    a.set_identity("ann", "developer")
    g = a.request_jit("ann", "x", "customer-db", ["read"], "fix", 10)
    assert g.status == "APPROVED"
    s2 = SQLiteStore(p)
    assert Enforcer(store=s2).check("192.0.2.1", "x", 1).action == "BLOCK"
    assert HostRegistry(store=s2).is_trusted("192.0.2.2")
    b = PolicyDecisionPoint(policy, store=s2, strict=True)
    assert b.grants[g.grant_id].active() and b.identities["ann"]["role"] == "developer"
    b.set_identity("ann", "employee")                    # demotion on one node revokes it on the other
    a.load()
    assert not a.grants[g.grant_id].active()


def test_inline_path_honours_shadow_mode_and_management():
    from ngfw.dataplane.flowtracker import Packet
    from ngfw.dataplane.inline import InlineEngine
    from ngfw.firewall.enforcer import Enforcer
    from ngfw.firewall.protections import ProtectionConfig, ProtectionEngine
    from ngfw.soar.safety import SafetyController

    def drops(src, **kw):
        fw = Enforcer(mgmt_cidrs=["10.0.0.0/24"])
        e = InlineEngine(enforcer=fw, protection=ProtectionEngine(ProtectionConfig()), **kw)
        v = [e.on_packet(Packet(1 + i / 100, src, "10.1.0.1", 4000 + i, i + 1, "tcp", 60, syn=True)) for i in range(30)]
        return v.count("DROP"), len(fw.list())
    assert drops("198.51.100.1")[0] > 0
    assert drops("198.51.100.1", safety=SafetyController(mode="shadow")) == (0, 0)
    assert drops("10.0.0.5") == (0, 0)


def test_guardrails_check_the_host_soar_would_act_on():
    from ngfw.soar.safety import Guardrails, SafetyController
    sc = SafetyController("autonomous", Guardrails(protected_cidrs=["192.168.5.0/24", "172.20.0.0/16"]))
    for host in ("192.168.5.10", "172.20.1.1"):
        for ev in ({"src_ip": host, "dst_ip": "8.8.8.8"}, {"src_ip": "8.8.8.8", "dst_ip": host}):
            assert sc.decide("isolate_internal_host", {}, ev)[0] == "skip", ev
