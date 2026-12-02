"""Bounded traffic for the CogniSecure live lab. Runs inside the lab's client or attacker container.

  python /lab/trafficgen.py probe  --dst 10.66.2.10 --port 8080      one HTTP request; exit 0 if it worked
  python /lab/trafficgen.py normal --dst 10.66.2.10 --port 8080 --count 20 --rate 2
  python /lab/trafficgen.py scan   --dst 10.66.2.10 --ports 1-200 --rate 50
  python /lab/trafficgen.py icmp   --dst 10.66.2.10 --rate 250 --seconds 8

Safety:
  - The destination must be inside CS_LAB_TARGETS (default 10.66.2.0/24). Anything else, including
    every public address, is refused before a single packet is sent (exit code 2).
  - Every scenario has a hard time limit (at most 60 s) and a capped rate, then stops by itself.
  - It is one process with no children, so nothing is left running.
  - It prints its scenario and destination first, and a JSON summary with exact counts last.
"""
import argparse
import ipaddress
import json
import os
import socket
import struct
import sys
import time

MAX_SECONDS = 60
CAPS = {"normal": 20.0, "scan": 200.0, "icmp": 400.0}       # packets or connections per second


def allowed(dst: str) -> ipaddress.IPv4Address:
    nets = [ipaddress.ip_network(n.strip()) for n in os.getenv("CS_LAB_TARGETS", "10.66.2.0/24").split(",") if n.strip()]
    try:
        ip = ipaddress.ip_address(dst)
    except ValueError:
        sys.exit(f"REFUSED: {dst!r} is not an IP address (names are not resolved, so nothing leaves the lab)")
    if ip.is_global or not any(ip in n for n in nets):
        print(json.dumps({"scenario": "refused", "dst": dst, "allowed": [str(n) for n in nets]}))
        sys.stderr.write(f"REFUSED: {dst} is not inside the lab ({', '.join(map(str, nets))}). Nothing was sent.\n")
        sys.exit(2)
    return ip


def pace(rate: float):
    gap, nxt = 1.0 / rate, time.monotonic()
    while True:
        nxt += gap
        yield
        delay = nxt - time.monotonic()
        if delay > 0:
            time.sleep(delay)


def http_get(dst: str, port: int, timeout: float) -> tuple[bool, str]:
    t0 = time.monotonic()
    try:
        with socket.create_connection((dst, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(f"GET /health HTTP/1.0\r\nHost: {dst}\r\nUser-Agent: cs-lab\r\n\r\n".encode())
            data = b""
            while chunk := s.recv(4096):
                data += chunk
        ok = data.startswith(b"HTTP/1.0 200") or data.startswith(b"HTTP/1.1 200")
        return ok, f"HTTP {data[9:12].decode(errors='replace') or '?'} in {time.monotonic() - t0:.3f}s"
    except socket.timeout:
        return False, f"timed out after {timeout:.1f}s (no answer: dropped)"
    except OSError as e:
        return False, f"{type(e).__name__}: {e.strerror or e}"


def probe(a) -> int:
    ok, detail = http_get(a.dst, a.port, a.timeout)
    print(json.dumps({"scenario": "probe", "src": os.getenv("CS_NODE", "?"), "dst": f"{a.dst}:{a.port}", "ok": ok,
                      "detail": detail}))
    return 0 if ok else 1


def normal(a) -> int:
    rate, limit = min(a.rate, CAPS["normal"]), min(a.seconds, MAX_SECONDS)
    print(f"# scenario=normal dst={a.dst}:{a.port} count={a.count} rate={rate}/s limit={limit}s", flush=True)
    sent = ok = 0
    end = time.monotonic() + limit
    for _ in pace(rate):
        if sent >= a.count or time.monotonic() > end:
            break
        good, _detail = http_get(a.dst, a.port, 2.0)
        sent += 1
        ok += good
    print(json.dumps({"scenario": "normal", "dst": f"{a.dst}:{a.port}", "requests": sent, "succeeded": ok,
                      "failed": sent - ok}))
    return 0 if sent and ok == sent else 1


def ports(spec: str) -> list[int]:
    lo, _, hi = spec.partition("-")
    lo_i, hi_i = int(lo), int(hi or lo)
    if not 1 <= lo_i <= hi_i <= 65535 or hi_i - lo_i > 2000:
        sys.exit("REFUSED: ports must be a range inside 1-65535 of at most 2000 ports")
    return list(range(lo_i, hi_i + 1))


def scan(a) -> int:
    """A TCP connect scan, as nmap -sT does: one connection attempt per port."""
    rate, limit = min(a.rate, CAPS["scan"]), min(a.seconds, MAX_SECONDS)
    todo = ports(a.ports)
    print(f"# scenario=scan dst={a.dst} ports={a.ports} ({len(todo)}) rate={rate}/s limit={limit}s", flush=True)
    counts = {"attempts": 0, "open": 0, "refused": 0, "no_answer": 0, "other": 0}
    end = time.monotonic() + limit
    it = iter(todo)
    for _ in pace(rate):
        port = next(it, None)
        if port is None or time.monotonic() > end:
            break
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.3)
        try:
            err = s.connect_ex((a.dst, port))
        except OSError:
            err = -1
        finally:
            s.close()
        counts["attempts"] += 1
        key = {0: "open", 111: "refused", 11: "no_answer", 110: "no_answer", 115: "no_answer"}.get(err, "other")
        counts[key] += 1
    print(json.dumps({"scenario": "scan", "dst": a.dst, **counts}))
    return 0


def icmp(a) -> int:
    """ICMP echo requests through an unprivileged ICMP socket (no raw sockets needed)."""
    rate, limit = min(a.rate, CAPS["icmp"]), min(a.seconds, MAX_SECONDS)
    print(f"# scenario=icmp dst={a.dst} rate={rate}/s limit={limit}s", flush=True)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    s.setblocking(False)
    sent = replies = 0
    end = time.monotonic() + limit
    for seq in pace(rate):
        if time.monotonic() > end:
            break
        payload = struct.pack("!d", time.time()) + b"cs-lab" * 4
        hdr = struct.pack("!BBHHH", 8, 0, 0, 0, sent & 0xFFFF)
        try:
            s.sendto(hdr + payload, (a.dst, 0))
            sent += 1
        except OSError:
            pass
        try:
            while s.recv(2048):
                replies += 1
        except (BlockingIOError, OSError):
            pass
    time.sleep(0.5)
    try:
        while s.recv(2048):
            replies += 1
    except (BlockingIOError, OSError):
        pass
    s.close()
    print(json.dumps({"scenario": "icmp", "dst": a.dst, "sent": sent, "replies": replies}))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("scenario", choices=["probe", "normal", "scan", "icmp"])
    ap.add_argument("--dst", default="10.66.2.10")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--ports", default="1-200")
    ap.add_argument("--count", type=int, default=10)
    ap.add_argument("--rate", type=float, default=5.0)
    ap.add_argument("--seconds", type=float, default=20.0)
    ap.add_argument("--timeout", type=float, default=3.0)
    a = ap.parse_args()
    allowed(a.dst)
    return {"probe": probe, "normal": normal, "scan": scan, "icmp": icmp}[a.scenario](a)


if __name__ == "__main__":
    sys.exit(main())
