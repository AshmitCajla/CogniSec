"""A real Redis server is stopped, killed and restarted while rules are in force."""
import os
import shutil
import signal
import subprocess
import time

import pytest

from ngfw.firewall.enforcer import Enforcer, Rule

pytestmark = pytest.mark.skipif(not (os.getenv("CS_FAILURE_LAB") and shutil.which("redis-server")),
                                reason="BLOCKED BY ENVIRONMENT: run scripts/failure_lab.sh")
PORT = "6399"


class Redis:
    def __init__(self, folder):
        self.folder, self.proc = str(folder), None

    def start(self):
        import redis
        self.proc = subprocess.Popen(["redis-server", "--port", PORT, "--dir", self.folder, "--appendonly", "yes",
                                      "--appendfsync", "always"], stdout=subprocess.DEVNULL)
        c = redis.from_url(f"redis://127.0.0.1:{PORT}/0")
        for _ in range(100):
            try:
                return c.ping()
            except redis.exceptions.RedisError:
                time.sleep(0.1)
        raise RuntimeError("redis-server did not start")

    def stop(self, sig=signal.SIGTERM):
        if self.proc.poll() is None:
            self.proc.send_signal(sig)
            self.proc.wait(10)


@pytest.fixture
def server(tmp_path):
    r = Redis(tmp_path)
    r.start()
    yield r
    r.stop(signal.SIGKILL)


def store():
    from ngfw.state.store import RedisStore
    return RedisStore(f"redis://127.0.0.1:{PORT}/0")


@pytest.mark.parametrize("how", [signal.SIGTERM, signal.SIGKILL], ids=["stopped", "killed"])
def test_rules_survive_a_redis_outage_and_new_ones_are_saved_later(server, how):
    fw = Enforcer(store=store(), cache_ttl=0)
    old = fw.add(Rule("BLOCK", src_ip="198.51.100.1"))
    server.stop(how)
    new = fw.add(Rule("BLOCK", src_ip="198.51.100.2"))
    assert not fw.status()["healthy"]
    assert fw.check("198.51.100.1", "10.0.0.1", 80) and fw.check("198.51.100.2", "10.0.0.1", 80)
    server.start()
    fw.reconcile()
    assert fw.status()["healthy"]
    assert {r["rule_id"] for r in Enforcer(store=store()).list()} == {old.rule_id, new.rule_id}


def test_a_rule_removed_during_the_outage_does_not_come_back(server):
    fw = Enforcer(store=store(), cache_ttl=0)
    r = fw.add(Rule("BLOCK", src_ip="198.51.100.1"))
    server.stop()
    assert fw.remove(r.rule_id)
    server.start()
    fw.reconcile()
    assert fw.list() == [] and Enforcer(store=store()).list() == []


def test_an_emergency_stop_holds_through_an_outage(server):
    fw = Enforcer(store=store(), cache_ttl=0)
    fw.add(Rule("BLOCK", src_ip="198.51.100.1"))
    fw.emergency_disable()
    server.stop()
    for _ in range(3):
        fw.reconcile()
    assert fw.suspended and fw.check("198.51.100.1", "10.0.0.1", 80) is None
    server.start()
    fw.reconcile()
    assert fw.suspended
    second = Enforcer(store=store())        # a new process reads the stop from Redis
    second.reconcile()
    assert second.suspended and second.list()[0]["enforcement"] == "emergency_stop"
    assert second.resume() and not second.suspended
    fw.reconcile()
    assert not fw.suspended                 # and the first process follows an explicit resume


def test_access_decisions_are_refused_while_redis_is_down(server):
    """Deciding access on old trust data is not safe, so this fails closed."""
    from ngfw.zerotrust.pdp import AccessRequest, PolicyDecisionPoint
    pdp = PolicyDecisionPoint("config/policy.yaml", store=store(), strict=True)
    req = AccessRequest("ann", "", "d", next(iter(pdp.policy["resources"])))
    assert pdp.evaluate(req).decision == "DENY"
    server.stop()
    with pytest.raises(Exception, match="(?i)connect|refused"):
        pdp.evaluate(req)


def test_startup_is_refused_without_redis(server):
    server.stop()
    with pytest.raises(Exception, match="(?i)connect|refused"):
        store()
