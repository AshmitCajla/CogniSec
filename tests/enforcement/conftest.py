"""attacker ns -- gateway (this container) -- server ns, on IPv4 and IPv6."""
import os
import subprocess
import time

import pytest

ATT4, SRV4, GW4 = "10.99.1.2", "10.99.2.2", "10.99.1.1"
ATT6, SRV6 = "fd99:1::2", "fd99:2::2"

SERVER = """
import socket, threading, time
def tcp(f, a, p):
    s = socket.socket(f, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((a, p)); s.listen(64)
    while True:
        c, _ = s.accept(); c.sendall(b'ok'); c.close()
def udp(f, a, p):
    s = socket.socket(f, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, 33, 16 << 20)       # SO_RCVBUFFORCE: see udp_echo_count
    assert s.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) >= 16 << 20
    s.bind((a, p))
    while True:
        d, peer = s.recvfrom(2048); s.sendto(d, peer)
for f, a in ((socket.AF_INET, '0.0.0.0'), (socket.AF_INET6, '%s')):
    for p in (80, 22):
        threading.Thread(target=tcp, args=(f, a, p), daemon=True).start()
    threading.Thread(target=udp, args=(f, a, 5353), daemon=True).start()
print('ready', flush=True)
time.sleep(3600)
"""


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"{cmd}: {r.stderr.strip()}")
    return r


def in_ns(ns, code):
    prefix = ["ip", "netns", "exec", ns] if ns else []
    r = subprocess.run([*prefix, "python", "-c", code], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


def tcp_ok(dst, port=80, ns="attacker"):
    return in_ns(ns, f"""
import socket
try:
    s = socket.create_connection(({dst!r}, {port}), timeout=0.7); print(s.recv(2) == b'ok')
except OSError:
    print(False)""") == "True"


def udp_ok(dst, port=5353, ns="attacker"):
    return in_ns(ns, f"""
import socket
s = socket.socket(socket.AF_INET6 if ':' in {dst!r} else socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.7)
try:
    s.sendto(b'hi', ({dst!r}, {port})); print(s.recvfrom(10)[0] == b'hi')
except OSError:
    print(False)""") == "True"


def ping_ok(dst, ns="attacker"):
    return sh(f"ip netns exec {ns} ping -c1 -W1 {dst}", check=False).returncode == 0


def udp_echo_count(dst, n, port=5353):
    """Send n datagrams quickly and count the replies.

    Replies are read while sending, and both ends have large buffers. On a busy computer, small
    buffers lost up to 80% of the datagrams, with or without CogniSecure. Use udp_buffer_losses()
    to check that no loss is counted against the firewall by mistake, or hidden.
    """
    return int(in_ns("attacker", f"""
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); got = 0
s.setsockopt(socket.SOL_SOCKET, 33, 16 << 20)
for i in range({n}):
    s.sendto(b'x', ({dst!r}, {port}))
    try:
        while True: s.recv(10, socket.MSG_DONTWAIT); got += 1
    except BlockingIOError: pass
s.settimeout(0.5)
try:
    while True: s.recv(10); got += 1
except OSError: pass
print(got)"""))


def udp_buffer_losses() -> int:
    """Datagrams that reached the client or server, but were lost in their receive buffers."""
    total = 0
    for ns in ("attacker", "server"):
        rows = [x.split() for x in sh(f"ip netns exec {ns} cat /proc/net/snmp").stdout.splitlines() if x.startswith("Udp:")]
        total += int(dict(zip(rows[0], rows[1]))["RcvbufErrors"])
    return total


def queue_drops() -> list[tuple[int, int]]:
    """(dropped because the queue was full, dropped on the way to the program) for each NFQUEUE."""
    with open("/proc/net/netfilter/nfnetlink_queue") as f:
        return [tuple(int(x) for x in line.split()[5:7]) for line in f]


def kernel():
    return sh("nft list ruleset").stdout


@pytest.fixture(scope="session", autouse=True)
def lab():
    if os.getenv("CS_KERNEL_LAB") != "1":
        pytest.skip("BLOCKED BY ENVIRONMENT: needs the kernel lab; run scripts/enforcement_lab.sh")
    procs = []
    for i, ns in ((1, "attacker"), (2, "server")):
        sh(f"ip netns add {ns}")
        sh(f"ip link add gw{i} type veth peer name eth0 netns {ns}")
        sh(f"ip addr add 10.99.{i}.1/24 dev gw{i} && ip -6 addr add fd99:{i}::1/64 dev gw{i} nodad "
           f"&& ip link set gw{i} up")
        n = f"ip netns exec {ns}"
        sh(f"{n} ip link set lo up && {n} ip addr add 10.99.{i}.2/24 dev eth0 "
           f"&& {n} ip -6 addr add fd99:{i}::2/64 dev eth0 nodad && {n} ip link set eth0 up")
        sh(f"{n} ip route add default via 10.99.{i}.1 && {n} ip -6 route add default via fd99:{i}::1")
    sh("ip link set lo up")
    for prefix, v6 in ((["ip", "netns", "exec", "server"], SRV6), ([], "fd99:1::1"),
                       (["ip", "netns", "exec", "attacker"], ATT6)):
        p = subprocess.Popen([*prefix, "python", "-c", SERVER % v6], stdout=subprocess.PIPE, text=True)
        assert p.stdout.readline().strip() == "ready"
        procs.append(p)
    deadline = time.time() + 15     # IPv6 neighbour discovery takes a moment on new links
    while not all((tcp_ok(SRV4), tcp_ok(SRV6), tcp_ok("fd99:1::1"), tcp_ok(ATT6, ns="server"))):
        assert time.time() < deadline, "lab network did not come up"
        time.sleep(0.2)
    yield
    for p in procs:
        p.kill()


@pytest.fixture(autouse=True)
def clean(lab):
    sh("nft flush ruleset")
    yield
    sh("nft flush ruleset")
