"""Record every lab session for the dataset: a fixed plan, so it can be repeated.

    python3 scripts/traffic_sessions.py OUT_DIR [--parallel 3] [--round2 | --round3]

Uses only the standard library. Needs Docker. Existing sessions are kept, so it can be resumed.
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


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--parallel", type=int, default=3)
    ap.add_argument("--round2", action="store_true", help="record only the new round 2 test sessions")
    ap.add_argument("--round3", action="store_true", help="record only the new round 3 test sessions")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    def run(s):
        sid, split, seed, seconds, attacks = s
        if os.path.exists(os.path.join(a.out, f"{sid}.json")):
            return sid, 0, "kept"
        r = subprocess.run([os.path.join(ROOT, "scripts", "traffic_lab.sh"), a.out, sid, split, str(seed),
                            str(seconds), ",".join(attacks)], capture_output=True, text=True)
        return sid, r.returncode, (r.stdout or r.stderr).strip()[-600:]

    # build the image once, before the sessions start in parallel
    subprocess.run(["docker", "build", "-q", "-t", "cstest-traffic", os.path.join(ROOT, "lab", "traffic")], check=True)
    failed = 0
    with cf.ThreadPoolExecutor(a.parallel) as ex:
        for sid, code, text in ex.map(run, plan_round3() if a.round3 else plan_round2() if a.round2 else plan()):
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
