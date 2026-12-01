"""Every firewall state, verified by real packets and the kernel's own ruleset."""
import os
import threading
import time

import pytest

from ngfw.firewall.enforcer import Enforcer, Rule, RuleError
from ngfw.firewall.nft import EnforcementError
from ngfw.state.store import MemoryStore

from .conftest import (ATT4, ATT6, GW4, SRV4, SRV6, in_ns, kernel, ping_ok, sh, tcp_ok, udp_echo_count,
                       udp_ok)


def live(**kw):
    kw.setdefault("cache_ttl", 0)
    return Enforcer("nftables", execute=True, **kw)


def state(fw, r):
    return next(x["enforcement"] for x in fw.list() if x["rule_id"] == r.rule_id)


# -------------------------------------------------------------------------------- states
def test_baseline_traffic_flows_with_no_rules():
    live()
    assert tcp_ok(SRV4) and tcp_ok(SRV6) and udp_ok(SRV4) and udp_ok(SRV6)
    assert ping_ok(SRV4) and ping_ok(SRV6)


@pytest.mark.parametrize("src,dst", [(ATT4, SRV4), (ATT6, SRV6)], ids=["ipv4", "ipv6"])
def test_block_drops_tcp_udp_icmp_then_unblock_restores(src, dst):
    fw = live()
    r = fw.add(Rule("BLOCK", src_ip=src), strict=True)
    assert state(fw, r) == "enforced" and r.rule_id in kernel()
    assert not tcp_ok(dst) and not udp_ok(dst) and not ping_ok(dst)
    assert fw.backend.counters()[r.rule_id] > 0
    assert fw.remove(r.rule_id, strict=True)
    assert r.rule_id not in kernel()
    assert tcp_ok(dst) and udp_ok(dst) and ping_ok(dst)


def test_block_one_family_leaves_the_other():
    live().add(Rule("BLOCK", src_ip=ATT4))
    assert not tcp_ok(SRV4) and tcp_ok(SRV6)


def test_block_network_cidr():
    live().add(Rule("BLOCK", src_ip="10.99.1.0/24"))
    assert not tcp_ok(SRV4)


def test_port_rule_covers_tcp_and_udp_but_not_other_ports():
    fw = live()
    fw.add(Rule("BLOCK", src_ip=ATT4, dst_port=22))
    assert not tcp_ok(SRV4, 22) and tcp_ok(SRV4, 80)
    fw.add(Rule("BLOCK", src_ip=ATT4, dst_port=5353))
    assert not udp_ok(SRV4)


def test_proto_rules():
    fw = live()
    r = fw.add(Rule("BLOCK", src_ip=ATT4, proto="icmp"))
    assert not ping_ok(SRV4) and tcp_ok(SRV4)
    fw.remove(r.rule_id)
    fw.add(Rule("BLOCK", src_ip=ATT4, proto="udp"))
    assert not udp_ok(SRV4) and tcp_ok(SRV4) and ping_ok(SRV4)


def test_isolate_cuts_both_directions():
    live().add(Rule("ISOLATE", src_ip=SRV4))
    assert not tcp_ok(SRV4)
    assert not tcp_ok(ATT4, ns="server")


def test_block_is_one_directional_unlike_isolate():
    live().add(Rule("BLOCK", src_ip=SRV4, proto="udp"))
    assert not udp_ok(SRV4)                  # the server's replies have it as source
    assert tcp_ok(SRV4)


def test_rate_limit_drops_excess_only():
    assert udp_echo_count(SRV4, 400) > 300
    live().add(Rule("RATE_LIMIT", src_ip=ATT4))
    got = udp_echo_count(SRV4, 400)
    assert 0 < got < 150, got


def test_monitor_and_allow_do_not_drop():
    fw = live()
    m = fw.add(Rule("MONITOR", src_ip=ATT4))
    assert tcp_ok(SRV4) and fw.backend.counters()[m.rule_id] > 0
    a = fw.add(Rule("ALLOW", src_ip=ATT4))
    assert tcp_ok(SRV4) and state(fw, a) == "enforced"


@pytest.mark.parametrize("order", [("ALLOW", "BLOCK"), ("BLOCK", "ALLOW")])
def test_conflicts_resolve_by_severity_whatever_the_order(order):
    fw = live()
    for action in order:
        fw.add(Rule(action, src_ip=ATT4))
    assert fw.check(ATT4, SRV4, 80).action == "BLOCK"
    assert not tcp_ok(SRV4)


# ------------------------------------------------------------------------- transitions
def test_transition_monitor_block_allow():
    fw = live()
    m = fw.add(Rule("MONITOR", src_ip=ATT4))
    assert tcp_ok(SRV4)
    b = fw.add(Rule("BLOCK", src_ip=ATT4))
    assert not tcp_ok(SRV4)
    fw.remove(b.rule_id), fw.remove(m.rule_id)
    fw.add(Rule("ALLOW", src_ip=ATT4))
    assert tcp_ok(SRV4)


@pytest.mark.parametrize("store", [None, MemoryStore], ids=["local", "store"])
def test_block_expires_in_the_kernel(store):
    fw = live(store=store() if store else None)
    r = fw.add(Rule("BLOCK", src_ip=ATT4, ttl_seconds=1))
    assert not tcp_ok(SRV4)
    time.sleep(1.3)
    fw.expire()
    assert r.rule_id not in kernel() and fw.list() == []
    assert tcp_ok(SRV4)


def test_permanent_rule_is_not_shortened_by_a_timed_one():
    fw = live(store=MemoryStore())
    fw.add(Rule("BLOCK", src_ip=ATT4, ttl_seconds=None))
    r = fw.add(Rule("BLOCK", src_ip=ATT4, ttl_seconds=1))
    assert r.ttl_seconds is None and len(fw.list()) == 1 and kernel().count("drop") == 1


# ------------------------------------------------------------------- restart / recovery
def test_restart_restores_stored_rules_without_duplicates():
    store = MemoryStore()
    live(store=store).add(Rule("BLOCK", src_ip=ATT4, ttl_seconds=None))
    for _ in range(3):
        fw = live(store=store)
    assert kernel().count("counter packets") == 1 and not tcp_ok(SRV4)
    sh("nft flush ruleset")                  # as after a reboot
    assert tcp_ok(SRV4)
    live(store=store)
    assert not tcp_ok(SRV4) and len(fw.list()) == 1


def test_restart_without_stored_rules_clears_orphans():
    live().add(Rule("BLOCK", src_ip=ATT4))
    live()
    assert "drop" not in kernel() and tcp_ok(SRV4)


@pytest.mark.parametrize("tamper", ["nft flush chain inet cognisecure forward",
                                    "nft delete table inet cognisecure",
                                    "nft insert rule inet cognisecure forward accept"])
def test_external_tampering_is_repaired(tamper):
    fw = live()
    fw.add(Rule("BLOCK", src_ip=ATT4))
    sh(tamper)
    assert tcp_ok(SRV4)                      # the tampering really did open the firewall
    fw.expire()
    assert not tcp_ok(SRV4) and fw.status()["drift_repairs"] == 1


def test_no_false_drift_when_nothing_changed():
    fw = live()
    fw.add(Rule("RATE_LIMIT", src_ip=ATT4))
    tcp_ok(SRV4)
    for _ in range(3):
        fw.expire()
    assert fw.status()["drift_repairs"] == 0


def test_two_processes_share_one_table(tmp_path):
    store, lock = MemoryStore(), str(tmp_path / "l")
    a, b = live(store=store, lock_path=lock), live(store=store, lock_path=lock)
    a.add(Rule("BLOCK", src_ip="192.0.2.1"))
    b.add(Rule("BLOCK", src_ip="192.0.2.2"))
    a.expire(), b.expire()                   # also proves expire() -> reconcile() cannot deadlock
    assert "192.0.2.1" in kernel() and "192.0.2.2" in kernel()
    assert a.status()["drift_repairs"] == b.status()["drift_repairs"] == 0


def test_concurrent_adds_are_all_enforced():
    fw = live(store=MemoryStore())
    ts = [threading.Thread(target=lambda i=i: fw.add(Rule("BLOCK", src_ip=f"192.0.2.{i}"))) for i in range(1, 21)]
    [t.start() for t in ts], [t.join() for t in ts]
    assert all(r["enforcement"] == "enforced" for r in fw.list()) and kernel().count("drop") == 20


# ------------------------------------------------------------------------ failure modes
def test_backend_failure_is_reported_not_hidden(monkeypatch):
    fw = live()
    monkeypatch.setenv("PATH", "/nonexistent")
    with pytest.raises(EnforcementError):
        fw.add(Rule("BLOCK", src_ip=ATT4), strict=True)
    assert fw.list() == []                   # the operator change was undone
    r = fw.add(Rule("BLOCK", src_ip=ATT4))   # automated: kept, marked failed, retried
    assert state(fw, r) == "failed" and not fw.status()["healthy"]
    monkeypatch.undo()
    assert tcp_ok(SRV4)                      # traffic was NOT protected while failed
    fw.expire()
    assert state(fw, r) == "enforced" and fw.status()["healthy"] and not tcp_ok(SRV4)


def test_failed_removal_keeps_the_rule_visible(monkeypatch):
    fw = live(store=MemoryStore())
    r = fw.add(Rule("BLOCK", src_ip=ATT4))
    monkeypatch.setenv("PATH", "/nonexistent")
    with pytest.raises(EnforcementError):
        fw.remove(r.rule_id, strict=True)
    monkeypatch.undo()
    assert [x["rule_id"] for x in fw.list()] == [r.rule_id] and not tcp_ok(SRV4)


def test_insufficient_permission_is_reported():
    pid = os.fork()
    if pid == 0:
        os.setuid(65534)
        s = live().status()
        os._exit(0 if not s["healthy"] and s["kernel_error"] else 1)
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0


def test_store_outage_keeps_enforcing_and_recovers():
    class Flaky(MemoryStore):
        down = False

        def _gate(self):
            if self.down:
                raise ConnectionError("store down")

        def hvals(self, ns):
            self._gate()
            return super().hvals(ns)

        def hset(self, *a, **k):
            self._gate()
            return super().hset(*a, **k)

        def hdel(self, *a):
            self._gate()
            return super().hdel(*a)

    store = Flaky()
    fw = live(store=store)
    fw.add(Rule("BLOCK", src_ip=ATT4))
    store.down = True
    fw.expire()
    assert not tcp_ok(SRV4) and not fw.status()["healthy"]
    n = fw.add(Rule("BLOCK", src_ip="192.0.2.50"))
    assert state(fw, n) == "enforced"
    store.down = False
    fw.expire()
    assert fw.status()["healthy"] and len(store.hvals("fw_rules")) == 2


# ------------------------------------------------------------------------------- safety
def test_administrator_rules_are_preserved():
    sh("nft add table inet admin_owned && nft add chain inet admin_owned c "
       "&& nft add rule inet admin_owned c ip saddr 192.0.2.99 drop")
    fw = live()
    r = fw.add(Rule("BLOCK", src_ip=ATT4))
    fw.remove(r.rule_id)
    fw.emergency_disable()
    assert "admin_owned" in kernel() and "192.0.2.99" in kernel() and "cognisecure" not in kernel()


@pytest.mark.parametrize("bad", ["1.2.3.4 drop ; delete table inet admin_owned ; add rule x",
                                 "1.2.3.4\nflush ruleset", "0.0.0.0/0", "::/0", "::ffff:0:0/96", "fe80::1%eth0"])
def test_injection_and_match_all_are_refused(bad):
    sh("nft add table inet admin_owned")
    with pytest.raises(RuleError):
        live().add(Rule("BLOCK", src_ip=bad))
    assert "admin_owned" in kernel()


def test_management_network_cannot_be_locked_out():
    fw = live(mgmt_cidrs=["10.99.1.0/24"])
    for kw in ({"src_ip": ATT4}, {"src_ip": "10.0.0.0/8"}, {"dst_ip": ATT4}):
        with pytest.raises(RuleError):
            fw.add(Rule("BLOCK", **kw))
    # allowed because the target is the server, but management traffic still gets through
    fw.add(Rule("BLOCK", dst_ip=SRV4))
    assert tcp_ok(SRV4)


def test_emergency_disable_restores_traffic():
    fw = live()
    fw.add(Rule("BLOCK", src_ip=ATT4))
    assert not tcp_ok(SRV4)
    fw.emergency_disable()
    assert tcp_ok(SRV4) and not fw.status()["live"]


# ---------------------------------------------------------------------------- host mode
def test_host_mode_protects_this_machine():
    fw = live(mode="host")
    assert tcp_ok(GW4)
    r = fw.add(Rule("BLOCK", src_ip=ATT4))
    assert not tcp_ok(GW4)
    assert tcp_ok(SRV4)                      # forwarded traffic is out of scope in host mode
    fw.remove(r.rule_id)
    assert tcp_ok(GW4)


def test_host_mode_blocks_outbound_to_a_bad_destination():
    fw = live(mode="host")
    assert tcp_ok(SRV4, ns=None)
    fw.add(Rule("BLOCK", dst_ip=SRV4))
    assert not tcp_ok(SRV4, ns=None)


def test_host_mode_isolate_and_loopback():
    fw = live(mode="host")
    fw.add(Rule("ISOLATE", src_ip=SRV4))
    assert not tcp_ok(SRV4, ns=None) and not tcp_ok("10.99.2.1", ns="server")
    fw.add(Rule("BLOCK", src_ip="127.0.0.1"))
    assert tcp_ok("127.0.0.1", ns=None)      # local services always reach each other


# --------------------------------------------------------------------- emergency stop
def cli(*args, **env):
    import subprocess
    import sys
    return subprocess.run([sys.executable, "-m", "ngfw.cli", *args], capture_output=True, text=True,
                          env={**os.environ, **env}, cwd="/repo")


def test_command_line_stop_beats_a_running_service(tmp_path):
    from ngfw.state.store import SQLiteStore
    db = str(tmp_path / "s.db")
    fw = live(store=SQLiteStore(db))
    fw.add(Rule("BLOCK", src_ip=ATT4, ttl_seconds=None))
    assert not tcp_ok(SRV4)
    r = cli("emergency-stop", NGFW_STATE="sqlite", NGFW_STATE_PATH=db)
    assert r.returncode == 0, r.stdout + r.stderr
    fw.expire()                                  # the still-running service must not put it back
    assert tcp_ok(SRV4) and fw.suspended and "cognisecure" not in kernel()
    again = live(store=SQLiteStore(db))          # nor may a restart
    assert tcp_ok(SRV4) and not again.live
    assert cli("resume", "--yes", NGFW_STATE="sqlite", NGFW_STATE_PATH=db).returncode == 0
    fw.expire()
    assert not tcp_ok(SRV4)


def test_command_line_stop_opens_traffic_with_broken_state_and_config():
    live().add(Rule("BLOCK", src_ip=ATT4))
    assert not tcp_ok(SRV4)
    r = cli("emergency-stop", "--env", "/does/not/exist", NGFW_STATE="redis", REDIS_URL="redis://127.0.0.1:1/0")
    assert tcp_ok(SRV4)
    assert r.returncode == 1 and "STOP the CogniSecure service now" in r.stdout     # honest about the risk


# ------------------------------------------------------------- awkward traffic (v2)
def udp_big(dst):
    """A 4,000-byte datagram, which must be split into fragments, echoed back whole."""
    return in_ns("attacker", f"""
import socket
f = socket.AF_INET6 if ':' in {dst!r} else socket.AF_INET
s = socket.socket(f, socket.SOCK_DGRAM); s.settimeout(1)
try:
    s.sendto(b'f' * 2000, ({dst!r}, 5353)); print(len(s.recv(9000)))
except OSError:
    print(0)""")


@pytest.mark.parametrize("src,dst", [(ATT4, SRV4), (ATT6, SRV6)], ids=["ipv4", "ipv6"])
def test_fragmented_traffic_is_blocked_and_restored(src, dst):
    fw = live()
    assert udp_big(dst) == "2000"                           # 2,000 bytes do not fit in one packet
    assert sh(f"ip netns exec attacker ping -c1 -W1 -s 4000 {dst}", check=False).returncode == 0
    r = fw.add(Rule("BLOCK", src_ip=src), strict=True)
    assert udp_big(dst) == "0"
    assert sh(f"ip netns exec attacker ping -c1 -W1 -s 4000 {dst}", check=False).returncode != 0
    fw.remove(r.rule_id, strict=True)
    assert udp_big(dst) == "2000"


def test_malformed_packets_neither_pass_a_block_nor_break_the_firewall():
    fw = live()
    send = f"""
import os, socket
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
src, dst = socket.inet_aton({ATT4!r}), socket.inet_aton({SRV4!r})
for proto in (6, 17, 1, 47, 255):
    for body in (b'', b'\\0', b'\\xff' * 7, os.urandom(60), b'\\0' * 12 + b'\\xf0\\xff' + b'\\0' * 6):
        for frag in (0, 0x2000, 0x00ff):
            n = 20 + len(body)
            h = bytes([0x45, 0]) + n.to_bytes(2, 'big') + os.urandom(2) + frag.to_bytes(2, 'big') + bytes([64, proto, 0, 0])
            try: s.sendto(h + src + dst + body, ({SRV4!r}, 0))
            except OSError: pass
print('sent')"""
    assert in_ns("attacker", send) == "sent"
    assert tcp_ok(SRV4) and udp_ok(SRV4)                    # normal traffic still works
    r = fw.add(Rule("BLOCK", src_ip=ATT4), strict=True)
    before = fw.backend.counters()[r.rule_id]
    assert in_ns("attacker", send) == "sent"
    assert fw.backend.counters()[r.rule_id] > before        # they reached the block and were dropped
    assert not tcp_ok(SRV4) and tcp_ok(SRV6)
    assert fw.reconcile() and fw.drift_repairs == 0


def test_a_block_stops_a_connection_that_is_already_open():
    fw = live()
    code = f"""
import socket, sys, time
s = socket.create_connection(({SRV4!r}, 5999), timeout=2); s.settimeout(1.5)
s.sendall(b'one'); print(s.recv(10).decode(), flush=True)
sys.stdin.readline()
s.sendall(b'two')
try: print(s.recv(10).decode(), flush=True)
except OSError: print('blocked', flush=True)"""
    import subprocess
    echo = subprocess.Popen(["ip", "netns", "exec", "server", "python", "-c", """
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0', 5999)); s.listen()
print('up', flush=True)
c, _ = s.accept()
while (d := c.recv(10)): c.sendall(d)"""], stdout=subprocess.PIPE, text=True)
    try:
        assert echo.stdout.readline().strip() == "up"
        c = subprocess.Popen(["ip", "netns", "exec", "attacker", "python", "-c", code], text=True,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        assert c.stdout.readline().strip() == "one"
        fw.add(Rule("BLOCK", src_ip=ATT4), strict=True)
        c.stdin.write("\n")
        c.stdin.flush()
        assert c.stdout.readline().strip() == "blocked"
        c.wait(5)
    finally:
        echo.kill()


def test_reused_source_ports_and_many_connections_at_once():
    fw = live()
    many = f"""
import socket, concurrent.futures as cf
def one(i):
    s = socket.socket(); s.settimeout(1); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        if i < 5: s.bind(('', 45000 + i))
        s.connect(({SRV4!r}, 80)); return s.recv(2) == b'ok'
    except OSError: return False
    finally: s.close()
with cf.ThreadPoolExecutor(40) as ex: print(sum(ex.map(one, range(60))))"""
    assert int(in_ns("attacker", many)) >= 55               # a reused port can briefly be in TIME_WAIT
    r = fw.add(Rule("BLOCK", src_ip=ATT4), strict=True)
    assert in_ns("attacker", many) == "0"
    fw.remove(r.rule_id, strict=True)
    assert int(in_ns("attacker", many)) >= 55


def test_emergency_stop_state_in_the_kernel_and_after_restart():
    store = MemoryStore()
    fw = live(store=store)
    r = fw.add(Rule("BLOCK", src_ip=ATT4), strict=True)
    assert not tcp_ok(SRV4)
    fw.emergency_disable()
    assert state(fw, r) == "emergency_stop" and tcp_ok(SRV4) and "drop" not in kernel()
    again = live(store=store)                               # a restarted process must not start blocking
    for _ in range(3):
        again.reconcile()
        fw.expire()
    assert state(again, r) == "emergency_stop" and tcp_ok(SRV4)
    again.resume()
    assert state(again, r) == "enforced" and not tcp_ok(SRV4)


# ------------------------------------------------------------- anti-spoofing (RFC 3704)
SPOOF4, SPOOF6 = "10.99.2.77", "fd99:2::77"         # belong to the server's network, not the attacker's


def spoofed_arrives(src, dst):
    """Send a packet with a false source address, and say whether the server received it."""
    import subprocess
    six = ":" in dst
    rx = subprocess.Popen(["ip", "netns", "exec", "server", "python", "-c", f"""
import socket
s = socket.socket(socket.AF_INET{'6' if six else ''}, socket.SOCK_DGRAM); s.bind(({'"::"' if six else '"0.0.0.0"'}, 7001)); s.settimeout(1.5)
print('up', flush=True)
try: print(s.recvfrom(99)[1][0] == {src!r}, flush=True)
except OSError: print(False, flush=True)"""], stdout=subprocess.PIPE, text=True)
    assert rx.stdout.readline().strip() == "up"
    in_ns("attacker", f"""
import socket, struct
udp = struct.pack('>HHHH', 4444, 7001, 10, 0) + b'hi'
if {six}:
    a, b = socket.inet_pton(socket.AF_INET6, {src!r}), socket.inet_pton(socket.AF_INET6, {dst!r})
    t = a + b + struct.pack('>II', 10, 17) + udp
    n = sum(struct.unpack('>%dH' % (len(t) // 2), t)); n = (n & 65535) + (n >> 16); n = (n & 65535) + (n >> 16)
    udp = udp[:6] + struct.pack('>H', ~n & 65535 or 65535) + udp[8:]
    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW)
    s.sendto(struct.pack('>IHBB', 6 << 28, len(udp), 17, 64) + a + b + udp, ({dst!r}, 0))
else:
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    h = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 30, 1, 0, 64, 17, 0, socket.inet_aton({src!r}), socket.inet_aton({dst!r}))
    s.sendto(h + udp, ({dst!r}, 0))""")
    out = rx.stdout.readline().strip()
    rx.wait(5)
    return out == "True"


@pytest.mark.parametrize("src,spoof,dst", [(ATT4, SPOOF4, SRV4), (ATT6, SPOOF6, SRV6)], ids=["ipv4", "ipv6"])
def test_spoofed_sources_are_counted_or_dropped_and_real_ones_pass(src, spoof, dst):
    off = live()
    assert off.status()["antispoof"] == "off" and "fib" not in kernel()
    baseline = spoofed_arrives(spoof, dst)          # the system's own rp_filter may already drop IPv4
    if ":" in dst:
        assert baseline                             # Linux has no such check for IPv6, so this proves the test works
    monitor = live(antispoof="monitor")
    assert spoofed_arrives(spoof, dst) == baseline and monitor.backend.counters()["cs-antispoof"] >= 1
    drop = live(antispoof="drop")
    before = drop.backend.counters()["cs-antispoof"]
    assert not spoofed_arrives(spoof, dst) and drop.backend.counters()["cs-antispoof"] > before
    assert tcp_ok(dst) and udp_ok(dst) and ping_ok(dst)                 # real traffic is not affected
    r = drop.add(Rule("BLOCK", src_ip=src), strict=True)                # and ordinary rules still work
    assert state(drop, r) == "enforced" and not tcp_ok(dst)
    sh("nft flush chain inet cognisecure cs_antispoof")                 # someone removes the check
    drop.reconcile()
    assert "fib" in kernel() and drop.drift_repairs == 1
    live()                                                              # turned off again
    assert "fib" not in kernel() and spoofed_arrives(spoof, dst) == baseline


def test_antispoofing_exempts_management_and_stops_in_an_emergency():
    fw = live(antispoof="drop", mgmt_cidrs=["fd99:2::77"])
    assert spoofed_arrives(SPOOF6, SRV6)            # an exempt management address
    assert not spoofed_arrives("fd99:2::78", SRV6)
    fw.emergency_disable()
    assert "fib" not in kernel() and spoofed_arrives("fd99:2::78", SRV6)
    with pytest.raises(ValueError, match="NGFW_ANTISPOOF"):
        live(antispoof="strict")


def test_fail_open_limit_passes_extra_packets_when_nothing_reads_the_queue_fast_enough():
    """With a full queue, the kernel drops packets, so extra packets must never enter it."""
    from ngfw.dataplane.nfqueue import _setup_nft, build_queue_rules, overload_count
    _setup_nft(build_queue_rules("forward", 7, 100))
    assert overload_count() == 0
    assert udp_echo_count(SRV4, 400) >= 395         # no program is listening, so ``bypass`` lets packets pass
    assert overload_count() > 300                   # and those over the limit never tried the queue
