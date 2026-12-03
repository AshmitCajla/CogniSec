"""Bounded test traffic for the CogniSecure cloud lab. Runs on a VPN client (the Mac) or the gateway.

  python3 trafficgen.py probe  --dst 10.88.0.2                    one GET /health; exit 0 if it worked
  python3 trafficgen.py normal --dst 10.88.0.2 --count 20 --rate 2   GET and POST requests
  python3 trafficgen.py burst  --dst 10.88.0.2 --count 150 --rate 30 a bounded HTTP request rate
  python3 trafficgen.py scan   --dst 10.88.0.2 --ports 1-200 --rate 40
  python3 trafficgen.py malformed --dst 10.88.0.2                 five malformed HTTP requests
  python3 trafficgen.py udpscan --dst 10.88.0.2 --count 150 --rate 15  empty UDP packets to random ports
  python3 trafficgen.py slow   --dst 10.88.0.2 --count 40          long connections that send almost nothing

Safety:
  * The destination must be inside CS_LAB_TARGETS (default 10.88.0.0/24, the private target's
    network). Anything else, including every public address, is refused before a packet is sent.
  * Each scenario is rate-capped and stops after at most 60 seconds. One process (burst uses threads), no children.
  * It prints the scenario and destination first and a JSON summary with exact counts last.
"""
import argparse
import errno
import ipaddress
import json
import os
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor

MAX_SECONDS = 60
CAPS = {"normal": 10.0, "burst": 50.0, "scan": 100.0, "udpscan": 50.0}


def allowed(dst: str) -> None:
    nets = [ipaddress.ip_network(n.strip()) for n in os.getenv("CS_LAB_TARGETS", "10.88.0.0/24").split(",") if n.strip()]
    try:
        ip = ipaddress.ip_address(dst)
    except ValueError:
        sys.exit(f"REFUSED: {dst!r} is not an IP address (names are not resolved)")
    if ip.is_global or not any(ip in n for n in nets):
        sys.stderr.write(f"REFUSED: {dst} is not inside the lab ({', '.join(map(str, nets))}). Nothing was sent.\n")
        sys.exit(2)


def pace(rate: float):
    gap, nxt = 1.0 / rate, time.monotonic()
    while True:
        nxt += gap
        yield
        d = nxt - time.monotonic()
        if d > 0:
            time.sleep(d)


def request(dst: str, port: int, raw: bytes, timeout: float) -> tuple[bool, str]:
    t0 = time.monotonic()
    try:
        with socket.create_connection((dst, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(raw)
            data = b""
            while chunk := s.recv(4096):
                data += chunk
        took = time.monotonic() - t0
        if not data.startswith(b"HTTP/"):
            return False, f"answer without an HTTP status line ({len(data)} bytes) in {took:.3f}s"
        code = data[9:12].decode(errors="replace")
        return code == "200", f"HTTP {code} in {took:.3f}s"
    except socket.timeout:
        return False, f"no answer within {timeout:.1f}s (dropped)"
    except OSError as e:
        return False, f"{errno.errorcode.get(e.errno, type(e).__name__)}: {e.strerror or e}"


def get(dst, port, path="/health"):
    return f"GET {path} HTTP/1.0\r\nHost: {dst}\r\nUser-Agent: cs-lab\r\n\r\n".encode()


def post(dst, port, body=b"name=lab&amount=42"):
    return (f"POST /echo HTTP/1.0\r\nHost: {dst}\r\nContent-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode() + body


def summary(**kw) -> None:
    print(json.dumps(kw), flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("scenario", choices=["probe", "normal", "burst", "scan", "malformed", "udpscan", "slow"])
    ap.add_argument("--dst", default="10.88.0.2")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--ports", default="1-200")
    ap.add_argument("--count", type=int, default=10)
    ap.add_argument("--rate", type=float, default=5.0)
    ap.add_argument("--seconds", type=float, default=30.0)
    ap.add_argument("--timeout", type=float, default=3.0)
    a = ap.parse_args()
    allowed(a.dst)
    limit = min(a.seconds, MAX_SECONDS)
    end = time.monotonic() + limit

    if a.scenario == "probe":
        ok, detail = request(a.dst, a.port, get(a.dst, a.port), a.timeout)
        summary(scenario="probe", dst=f"{a.dst}:{a.port}", ok=ok, detail=detail)
        return 0 if ok else 1

    if a.scenario in ("normal", "burst"):
        rate = min(a.rate, CAPS[a.scenario])
        print(f"# scenario={a.scenario} dst={a.dst}:{a.port} count={a.count} rate={rate}/s limit={limit}s", flush=True)
        sent = good = 0
        kinds = {"GET": 0, "POST": 0}
        # Requests start at the paced rate whatever the round trip is, on a few threads (one process).
        started_at = time.monotonic()
        with ThreadPoolExecutor(max_workers=min(32, max(1, int(rate * 2)))) as pool:
            futures = []
            for _ in pace(rate):
                if sent >= a.count or time.monotonic() > end:
                    break
                kind = "POST" if a.scenario == "normal" and sent % 4 == 3 else "GET"
                futures.append(pool.submit(request, a.dst, a.port, (post if kind == "POST" else get)(a.dst, a.port), 2.0))
                sent += 1
                kinds[kind] += 1
            good = sum(f.result()[0] for f in futures)
        took = time.monotonic() - started_at
        summary(scenario=a.scenario, dst=f"{a.dst}:{a.port}", requests=sent, succeeded=good, failed=sent - good,
                seconds=round(took, 2), achieved_rate=round(sent / took, 1) if took else None, **kinds)
        return 0 if sent and good == sent else 1

    if a.scenario == "udpscan":
        import random
        rate = min(a.rate, CAPS["udpscan"])
        ports = random.sample(range(1, 30000), min(a.count, 2000))
        print(f"# scenario=udpscan dst={a.dst} ports={len(ports)} rate={rate}/s limit={limit}s", flush=True)
        sent = answered = 0
        fam = socket.AF_INET6 if ":" in a.dst else socket.AF_INET
        for port, _ in zip(ports, pace(rate)):
            if time.monotonic() > end:
                break
            with socket.socket(fam, socket.SOCK_DGRAM) as u:
                u.settimeout(0.05)
                try:
                    u.sendto(b"", (a.dst, port))
                    u.recv(512)
                    answered += 1
                except OSError:
                    pass
            sent += 1
        summary(scenario="udpscan", dst=a.dst, probes=sent, answered=answered)
        return 0 if sent else 1

    if a.scenario == "slow":
        n = min(a.count, 120)
        print(f"# scenario=slow dst={a.dst}:{a.port} connections={n} hold=16s", flush=True)
        fam = socket.AF_INET6 if ":" in a.dst else socket.AF_INET
        held = []
        for _ in range(n):
            try:
                c = socket.create_connection((a.dst, a.port), timeout=a.timeout)
                c.sendall(b"POST /echo HTTP/1.1\r\nHost: lab\r\nContent-Length: 100000\r\n\r\n")
                held.append(c)
            except OSError:
                pass
        stop = time.monotonic() + min(16.0, limit)
        while time.monotonic() < stop:
            time.sleep(2)
            for c in held:
                try:
                    c.sendall(b"a")
                except OSError:
                    pass
        for c in held:
            c.close()
        summary(scenario="slow", dst=f"{a.dst}:{a.port}", connections=len(held))
        return 0 if held else 1

    if a.scenario == "malformed":
        cases = [b"GET\r\n\r\n", b"BREW / HTCPCP/1.0\r\n\r\n", b"GET / HTTP/1.1\r\nHost: " + b"a" * 5000 + b"\r\n\r\n",
                 b"\x00\x01\x02\x03garbage\r\n\r\n", b"POST /echo HTTP/1.0\r\nContent-Length: -5\r\n\r\n"]
        print(f"# scenario=malformed dst={a.dst}:{a.port} requests={len(cases)}", flush=True)
        results = [request(a.dst, a.port, c, 2.0)[1] for c in cases]
        after, detail = request(a.dst, a.port, get(a.dst, a.port), 2.0)
        summary(scenario="malformed", dst=f"{a.dst}:{a.port}", results=results, service_ok_after=after)
        return 0 if after else 1

    # scan: one TCP connection attempt per port, as nmap -sT does
    lo, _, hi = a.ports.partition("-")
    ports = list(range(int(lo), int(hi or lo) + 1))
    if not ports or ports[0] < 1 or ports[-1] > 65535 or len(ports) > 2000:
        sys.exit("REFUSED: ports must be a range inside 1-65535 of at most 2000 ports")
    rate = min(a.rate, CAPS["scan"])
    print(f"# scenario=scan dst={a.dst} ports={a.ports} ({len(ports)}) rate={rate}/s limit={limit}s", flush=True)
    c = {"attempts": 0, "open": 0, "refused": 0, "no_answer": 0, "other": 0}
    it = iter(ports)
    for _ in pace(rate):
        port = next(it, None)
        if port is None or time.monotonic() > end:
            break
        s = socket.socket()
        s.settimeout(0.4)
        try:
            err = s.connect_ex((a.dst, port))
        except OSError as e:
            err = e.errno or -1
        finally:
            s.close()
        c["attempts"] += 1
        c["open" if err == 0 else "refused" if err == errno.ECONNREFUSED
          else "no_answer" if err in (errno.EAGAIN, errno.ETIMEDOUT, errno.EINPROGRESS, errno.EWOULDBLOCK) else "other"] += 1
    summary(scenario="scan", dst=a.dst, **c)
    return 0


if __name__ == "__main__":
    sys.exit(main())
