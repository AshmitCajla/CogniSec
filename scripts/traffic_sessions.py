"""Record every lab session for the dataset: a fixed plan, so it can be repeated.

    python3 scripts/traffic_sessions.py OUT_DIR [--parallel 3] [--round2 | --round3 | --trial4 | --round4 | --trial5 | --round5]
    python3 scripts/traffic_sessions.py OUT_DIR --check      # trial sessions: did each tool run and send packets?
    python3 scripts/traffic_sessions.py OUT_DIR --encrypted {normal,trial,test}

The encrypted-traffic sessions use their own image (``cstest-traffic-enc``), so recording them never
changes the image that the other rounds use.

Uses only the standard library. Needs Docker. Existing sessions are kept, so it can be resumed.
``TRAFFIC_IMAGE`` names the Docker image (default ``cstest-traffic``), so checkouts that run at the same
time do not replace each other's image.
"""
import argparse
import concurrent.futures as cf
import json
import os
import random
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KNOWN = ["nmap_syn", "nmap_connect", "nmap_udp", "nmap_slow", "hping_syn_flood", "hping_udp_flood", "ab_http_flood",
         "hydra_ssh", "dns_tunnel_b32"]
HELD_OUT = ["py_random_scan", "nping_syn_flood", "slowloris", "py_conn_flood", "ssh_client_bruteforce",
            "dns_tunnel_hex"]
SPLITS = {"train": 12, "select": 4, "calibrate": 4, "test": 8}


def plan() -> list[tuple[str, str, int, int, list[str]]]:
    """(session, split, seed, seconds, attacks). Every split covers every known tool."""
    rng, out, seed = random.Random(2026), [], 100
    for split, count in SPLITS.items():
        for i in range(count):
            seed += 1
            start = (i * 5) % len(KNOWN)
            attacks = [KNOWN[(start + j) % len(KNOWN)] for j in range(5)]
            if split == "test":
                attacks = attacks[:3] + [HELD_OUT[(i * 3 + j) % len(HELD_OUT)] for j in range(3)]
            rng.shuffle(attacks)
            out.append((f"{split}-{i + 1:02d}", split, seed, 60, attacks))
    return out


def plan_round2() -> list[tuple[str, str, int, int, list[str]]]:
    """Eight new test sessions, with new seeds, for round 2 of the experiment."""
    rng, out = random.Random(7077), []
    for i in range(8):
        start = (i * 4 + 2) % len(KNOWN)
        attacks = [KNOWN[(start + j) % len(KNOWN)] for j in range(3)] + [HELD_OUT[(i * 3 + j) % len(HELD_OUT)] for j in range(3)]
        rng.shuffle(attacks)
        out.append((f"r2test-{i + 1:02d}", "test", 9001 + i, 60, attacks))
    return out


NEW_IN_ROUND_3 = ["nc_scan", "nping_udp_flood", "paramiko_bruteforce", "dns_tunnel_b64", "py_slow_post", "nmap_fin",
                  "curl_http_flood"]


def plan_round3() -> list[tuple[str, str, int, int, list[str]]]:
    """Ten new test sessions. Each has three known tools and four of the seven new ones."""
    rng, out = random.Random(30303), []
    for i in range(10):
        attacks = [KNOWN[(i * 4 + j) % len(KNOWN)] for j in range(3)] + [NEW_IN_ROUND_3[(i * 4 + j) % 7] for j in range(4)]
        rng.shuffle(attacks)
        out.append((f"r3test-{i + 1:02d}", "test", 33001 + i, 70, attacks))
    return out


NEW_IN_ROUND_4 = ["nmap_xmas", "nmap_ack", "py_udp_scan", "py_udp_spray", "http_keepalive_flood", "py_slow_read",
                  "medusa_ssh", "dns_tunnel_txt"]
# Tools that cannot choose their source share the first attacker address, so they never meet in a session.
_SHARED_SOURCE = {"nmap_connect", "hydra_ssh", "medusa_ssh"}


def plan_round4() -> list[tuple[str, str, int, int, list[str]]]:
    """Ten new test sessions. Each has three known tools and four of the eight new ones (each new tool 5 times)."""
    rng, out = random.Random(40404), []
    known = [k for k in KNOWN if k not in _SHARED_SOURCE]
    for i in range(10):
        new = [NEW_IN_ROUND_4[(i * 4 + j) % 8] for j in range(4)]
        attacks = [known[(i * 3 + j) % len(known)] for j in range(3)] + new
        rng.shuffle(attacks)
        out.append((f"r4test-{i + 1:02d}", "test", 44001 + i, 70, attacks))
    return out


def plan_trial4() -> list[tuple[str, str, int, int, list[str]]]:
    """Two short trial sessions that only check that each new tool runs. Discarded, never scored."""
    return [(f"r4trial-{i + 1:02d}", "test", 49001 + i, 50, NEW_IN_ROUND_4[i * 4:(i + 1) * 4]) for i in range(2)]


NEW_IN_ROUND_5 = [
    # round 4's three rule gaps: floods inside kept-alive connections, ACK scans, DNS tunnels on one port
    "ab_keepalive_flood", "hping_ack_scan", "dns_tunnel_oneport_slow",
    "py_tls_keepalive_flood", "nping_ack_scan", "dig_tunnel_fixed_port",
    "curl_keepalive_flood", "nmap_maimon", "dns_tunnel_oneport_mx",
    # other new tools
    "nmap_null", "hping_icmp_flood", "py_tls_conn_flood"]
GAPS = {"keepalive_flood": NEW_IN_ROUND_5[0:9:3], "ack_scan": NEW_IN_ROUND_5[1:9:3], "dns_one_port": NEW_IN_ROUND_5[2:9:3]}


def plan_round5() -> list[tuple[str, str, int, int, list[str]]]:
    """Ten new test sessions. Each has two known tools and five of the twelve new ones (each new tool 4 or 5 times)."""
    rng, out = random.Random(50505), []
    known = [k for k in KNOWN if k not in _SHARED_SOURCE]
    for i in range(10):
        new = [NEW_IN_ROUND_5[(i * 5 + j) % 12] for j in range(5)]
        attacks = [known[(i * 2 + j) % len(known)] for j in range(2)] + new
        rng.shuffle(attacks)
        out.append((f"r5test-{i + 1:02d}", "test", 55001 + i, 70, attacks))
    return out


def plan_trial5() -> list[tuple[str, str, int, int, list[str]]]:
    """Three short trial sessions that only check that each new tool runs. Discarded, never scored."""
    return [(f"r5trial-{i + 1:02d}", "test", 59001 + i, 50, NEW_IN_ROUND_5[i * 4:(i + 1) * 4]) for i in range(3)]


def check(out: str) -> int:
    """For trial sessions only: each tool's exit code and how many packets its address sent. No rule or model."""
    sys.path.insert(0, ROOT)
    from collections import Counter
    from ngfw.dataplane.packet import decode_frame, read_capture, source
    bad = 0
    for name in sorted(os.listdir(out)):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(out, name)) as f:
            m = json.load(f)
        if not m["session"].startswith("r5trial-"):
            raise SystemExit("--check is only for trial sessions, which are never scored")
        sent: Counter = Counter()
        with open(os.path.join(out, name[:-5] + ".pcap"), "rb") as f:
            for ts, link, frame in read_capture(f):
                p, why, ip = decode_frame(frame, link, ts)
                sent[p.src if p is not None else source(ip) if ip else None] += 1
        for r in m["attacks"]:
            ok = r["exit"] is not None and sent[r["src_ip"]] >= 20
            bad += not ok
            print(f"{m['session']} {r['tool']:24} exit={r['exit']} packets_sent={sent[r['src_ip']]} {'ok' if ok else 'CHECK'}")
        print(f"{m['session']} tcpdump: {m['tcpdump']}")
    return 1 if bad else 0


ENCRYPTED = ["tls_beacon_py", "tls_beacon_curl", "quic_beacon", "https_exfil_curl", "tls_exfil_slow_py",
             "tls_scan_nmap", "py_tls_legacy"]


def plan_encrypted(part: str) -> list[tuple[str, str, int, int, list[str]]]:
    """Encrypted-traffic sessions (docs/EXPERIMENTAL_METHODOLOGY.md, "Encrypted traffic"). 180 s each.

    ``normal``: six training and two calibration sessions with no attack. ``trial``: two sessions that only
    check that each tool runs (never scored). ``test``: eight sessions with three tools each. quic_beacon
    and tls_scan_nmap share the first attacker address, so they never meet in a session.
    """
    if part == "normal":
        return ([(f"enc-train-{i + 1:02d}", "train", 61001 + i, 180, []) for i in range(6)]
                + [(f"enc-cal-{i + 1:02d}", "calibrate", 61101 + i, 180, []) for i in range(2)])
    if part == "trial":
        return [("enc-trial-01", "test", 69001, 180, ENCRYPTED[:4]), ("enc-trial-02", "test", 69002, 180, ENCRYPTED[4:])]
    return [(f"enc-test-{i + 1:02d}", "test", 62001 + i, 180, [ENCRYPTED[(i * 3 + j) % 7] for j in range(3)])
            for i in range(8)]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--parallel", type=int, default=3)
    ap.add_argument("--round2", action="store_true", help="record only the new round 2 test sessions")
    ap.add_argument("--round3", action="store_true", help="record only the new round 3 test sessions")
    ap.add_argument("--round4", action="store_true", help="record only the new round 4 test sessions")
    ap.add_argument("--trial4", action="store_true", help="record the two round 4 trial sessions (never scored)")
    ap.add_argument("--round5", action="store_true", help="record only the new round 5 test sessions")
    ap.add_argument("--trial5", action="store_true", help="record the three round 5 trial sessions (never scored)")
    ap.add_argument("--check", action="store_true", help="report whether each trial tool ran")
    ap.add_argument("--encrypted", choices=["normal", "trial", "test"], help="record encrypted-traffic sessions")
    a = ap.parse_args()
    if a.check:
        return check(a.out)
    if a.encrypted:
        os.environ["TRAFFIC_IMAGE"] = "cstest-traffic-enc"
    os.makedirs(a.out, exist_ok=True)
    image = os.environ.setdefault("TRAFFIC_IMAGE", "cstest-traffic")

    def run(s):
        sid, split, seed, seconds, attacks = s
        if os.path.exists(os.path.join(a.out, f"{sid}.json")):
            return sid, 0, "kept"
        r = subprocess.run([os.path.join(ROOT, "scripts", "traffic_lab.sh"), a.out, sid, split, str(seed),
                            str(seconds), ",".join(attacks)], capture_output=True, text=True,
                           env={**os.environ, "TRAFFIC_IMAGE": image})
        return sid, r.returncode, (r.stdout or r.stderr).strip()[-600:]

    # build the image once, before the sessions start in parallel
    subprocess.run(["docker", "build", "-q", "-t", image, os.path.join(ROOT, "lab", "traffic")], check=True)
    failed = 0
    with cf.ThreadPoolExecutor(a.parallel) as ex:
        for sid, code, text in ex.map(run, plan_encrypted(a.encrypted) if a.encrypted else
                                           plan_trial5() if a.trial5 else plan_round5() if a.round5 else
                                           plan_trial4() if a.trial4 else plan_round4() if a.round4 else
                                           plan_round3() if a.round3 else plan_round2() if a.round2 else plan()):
            failed += code != 0
            print(f"{sid}: {'FAILED ' + text if code else 'kept' if text == 'kept' else 'recorded'}", flush=True)
    dropped = []
    for name in sorted(os.listdir(a.out)):
        if name.endswith(".json"):
            with open(os.path.join(a.out, name)) as f:
                m = json.load(f)
            if not any(x.startswith("0 packets dropped") for x in m["tcpdump"]):
                dropped.append((name, m["tcpdump"]))
    print(f"{failed} failed; sessions with dropped packets: {dropped or 'none'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
