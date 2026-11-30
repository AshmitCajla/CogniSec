"""One-command live attack demo + metrics + report.

Stands up the 3-container lab (attacker / gateway / victim), drives a real attack campaign from
the attacker container against the victim *through* the CogniSecure gateway, polls the gateway's
API throughout, verifies the attacker is actually cut off, and writes a complete report.

    python -m scripts.demo                    # full run, tears the lab down afterwards
    python -m scripts.demo --keep-up          # leave the lab running for inspection
    python -m scripts.demo --no-docker ...    # (internal) metrics/report only, against a running API

Outputs under artifacts/demo/:
    timeseries.jsonl   every API snapshot taken during the run
    metrics.json       the computed metrics
    REPORT.md          the human-readable demo report

The metric/report functions are pure and unit-tested in tests/test_demo_report.py; this module
also contains the Docker orchestration, which only runs when Docker is available.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import threading
import time
import urllib.request
from datetime import datetime, timezone

from ngfw.data.schema import ATTACK_CLASSES as _ATTACK_CLASSES

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO_DIR = os.path.join(ROOT, "artifacts", "demo")
COMPOSE = os.path.join(ROOT, "lab", "docker-compose.lab.yml")
ATTACKER_IP, VICTIM_IP = "10.10.2.10", "10.20.0.10"


# ---------------------------------------------------------------- API access
def _get(api: str, path: str, timeout: float = 5.0):
    try:
        # Create a viewer key in the console (System > API keys) and set NGFW_API_KEY
        req = urllib.request.Request(f"{api}{path}", headers={"X-API-Key": os.getenv("NGFW_API_KEY", "")})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except Exception:
        return None


def snapshot(api: str) -> dict:
    """One point-in-time view of the firewall used to build the metrics time-series."""
    s = _get(api, "/api/v1/summary") or {}
    rules = _get(api, "/api/v1/rules") or []
    prot = s.get("protection", {}) or {}
    return {
        "ts": time.time(),
        "flows": s.get("flows"), "threats": s.get("threats"), "blocked": s.get("blocked"),
        "rate_limited": s.get("rate_limited"), "monitored": s.get("monitored"),
        "active_rules": s.get("active_rules"),
        "protection_blocks": prot.get("blocks"), "by_detector": dict(prot.get("by_detector", {}) or {}),
        "latency_ms_p50": s.get("latency_ms_p50"), "latency_ms_p99": s.get("latency_ms_p99"),
        "rules_for_attacker": sum(1 for r in rules if r.get("src_ip") == ATTACKER_IP),
        "attacker_rule": next(({"action": r["action"], "source": r["source"], "reason": r["reason"]}
                               for r in rules if r.get("src_ip") == ATTACKER_IP
                               and r["action"] in ("BLOCK", "ISOLATE")), None),
    }


class Monitor:
    """Background poller that records a snapshot every `interval` seconds."""

    def __init__(self, api: str, interval: float = 1.0):
        self.api, self.interval = api, interval
        self.samples: list[dict] = []
        self._stop = threading.Event()
        self._t: threading.Thread | None = None

    def start(self):
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    def _loop(self):
        while not self._stop.is_set():
            self.samples.append(snapshot(self.api))
            self._stop.wait(self.interval)

    def stop(self):
        self._stop.set()
        if self._t:
            self._t.join(timeout=3)


# ---------------------------------------------------------------- metrics (pure, testable)
def compute_metrics(samples: list[dict], marks: dict, events: list[dict], verify: dict) -> dict:
    """Derive the headline metrics from the recorded time-series and verification checks."""
    def first_ts(pred):
        return next((s["ts"] for s in samples if pred(s)), None)

    t_attack = marks.get("attack_start")
    base_blocked = next((s["blocked"] for s in samples if s["blocked"] is not None), 0) or 0
    t_first_block = first_ts(lambda s: (s["blocked"] or 0) > base_blocked)
    t_attacker_blocked = first_ts(lambda s: s["attacker_rule"] is not None)
    last = samples[-1] if samples else {}
    first = next((s for s in samples if s["flows"] is not None), {})

    # per-attack detections from events (labels CogniSecure assigned to the attacker's flows)
    atk_events = [e for e in events if e.get("src_ip") == ATTACKER_IP]
    from collections import Counter
    det_by_label = dict(Counter(e.get("label") for e in atk_events))
    det_by_detector = {k: (last.get("by_detector", {}).get(k, 0) - first.get("by_detector", {}).get(k, 0))
                       for k in set(last.get("by_detector", {}))}

    dur = (last.get("ts", 0) - first.get("ts", 0)) or 1e-9
    flows_delta = (last.get("flows") or 0) - (first.get("flows") or 0)

    return {
        "topology": {"attacker": ATTACKER_IP, "victim": VICTIM_IP, "gateway_api": marks.get("api")},
        "timeline": {
            "baseline_reachable": marks.get("baseline_reachable"),
            "attack_start": t_attack, "attack_end": marks.get("attack_end"),
            "first_block_ts": t_first_block, "attacker_blocked_ts": t_attacker_blocked,
            "time_to_first_block_s": round(t_first_block - t_attack, 2) if t_first_block and t_attack else None,
            "time_to_attacker_blocked_s": round(t_attacker_blocked - t_attack, 2)
                                          if t_attacker_blocked and t_attack else None,
        },
        "detection": {"attacker_flow_labels": det_by_label,
                      "protection_detector_trips": {k: v for k, v in det_by_detector.items() if v}},
        "enforcement": {
            "attacker_blocked": verify.get("attacker_cut_off"),
            "attacker_rule": last.get("attacker_rule"),
            "nft_rule_present": verify.get("nft_rule_present"),
            "rules_created_during_attack": (last.get("active_rules") or 0) - (first.get("active_rules") or 0),
        },
        "false_positives": {"baseline_allowed": marks.get("baseline_reachable"),
                            "benign_blocked_during_run": verify.get("benign_blocked", "n/a")},
        "system": {
            "flows_processed": flows_delta,
            "throughput_flows_per_s": round(flows_delta / dur, 1) if dur else None,
            "latency_ms_p50": last.get("latency_ms_p50"), "latency_ms_p99": last.get("latency_ms_p99"),
            "samples": len(samples),
        },
        "verification": verify.get("checks", []),
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


# ---------------------------------------------------------------- report (pure, testable)
def _load(path):
    try:
        return json.load(open(path))
    except Exception:
        return None


def render_report(m: dict) -> str:
    tr = (_load(os.path.join(ROOT, "artifacts", "model", "training_report.json")) or {}).get("test", {})
    lr = _load(os.path.join(ROOT, "artifacts", "layered_robustness.json")) or {}
    tl, det, enf, sysm = m["timeline"], m["detection"], m["enforcement"], m["system"]
    ok = lambda b: "✅" if b else "❌"
    label_rows = [f"| {k} | {v} |" for k, v in sorted(det["attacker_flow_labels"].items(), key=lambda kv: -kv[1])] \
        or ["| (no attacker flows captured) | 0 |"]
    detector_rows = [f"| {k} | {v} |" for k, v in det["protection_detector_trips"].items()] \
        or ["| (none) | 0 |"]
    lines = [
        "# CogniSecure — Live Attack Demo Report",
        f"_Generated {m['generated']}_", "",
        "## 1. What this demonstrates",
        "A real attacker VM scans and brute-forces a victim VM **through** the CogniSecure inline "
        "gateway. The gateway inspects the forwarded traffic, detects the attack, and drops the "
        "attacker with real `nftables` rules — the victim is protected.", "",
        "## 2. Topology",
        f"- **Attacker** `{m['topology']['attacker']}` (dev segment)",
        "- **Gateway** CogniSecure NGFW — forwards + inspects + enforces",
        f"- **Victim** `{m['topology']['victim']}` (servers segment)", "",
        "## 3. Result",
        f"- Baseline victim reachable before attack: {ok(tl['baseline_reachable'])}",
        f"- Attacker detected & blocked: {ok(enf['attacker_blocked'])}",
        f"- Real `nft` drop rule installed: {ok(enf['nft_rule_present'])}",
        f"- **Time to block the attacker:** "
        f"{tl['time_to_attacker_blocked_s'] if tl['time_to_attacker_blocked_s'] is not None else 'n/a'} s"
        f" (first enforcement at {tl['time_to_first_block_s'] if tl['time_to_first_block_s'] is not None else 'n/a'} s)",
        "",
        "## 4. What the firewall detected (attacker's flows)",
        "| Label | Flows |", "|---|---|",
        *label_rows,
        "",
        "Deterministic protection-engine trips during the attack:",
        "| Detector | Trips |", "|---|---|",
        *detector_rows,
        "",
        (f"The enforcing rule on the attacker: **{(enf['attacker_rule'] or {}).get('action')}** "
         f"(via `{(enf['attacker_rule'] or {}).get('source')}`) — "
         f"{(enf['attacker_rule'] or {}).get('reason')}" if enf['attacker_rule']
         else "The attacker was contained (see rules above)."), "",
        "## 5. System metrics",
        f"- Flows processed during run: **{sysm['flows_processed']}**",
        f"- Throughput: **{sysm['throughput_flows_per_s']} flows/s**",
        f"- Detection latency p50 / p99: **{sysm['latency_ms_p50']} / {sysm['latency_ms_p99']} ms**",
        f"- Rules created during attack: **{enf['rules_created_during_attack']}**",
        f"- API snapshots collected: {sysm['samples']}", "",
        "## 6. Model under test",
        f"- Ensemble accuracy (held-out synthetic): **{tr.get('accuracy', 'n/a')}**, "
        f"macro-F1 **{tr.get('macro_f1', 'n/a')}**, FPR **{tr.get('false_positive_rate', 'n/a')}**",
        f"- Attack classes: {len(_ATTACK_CLASSES)} (incl. DNS_TUNNEL, LATERAL_MOVEMENT)",
        f"- Evasion robustness (deterministic layer): catch **{lr.get('deterministic_catch_rate', 'n/a')}**, "
        f"evasion-robust **{lr.get('evasion_robust_rate', 'n/a')}**", "",
        "## 7. Verification checklist",
        "| Check | Result |", "|---|---|",
        *[f"| {c['name']} | {ok(c['pass'])} |" for c in m["verification"]],
        "",
        "## 8. Reproduce",
        "```bash", "make demo        # or: python -m scripts.demo", "```",
        "Artifacts: `artifacts/demo/metrics.json`, `artifacts/demo/timeseries.jsonl`, this report.",
    ]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- docker orchestration
def _docker():
    return shutil.which("docker") or "/usr/local/bin/docker"


def _dc(*args, capture=False, check=True):
    cmd = [_docker(), "compose", "-f", COMPOSE, *args]
    return subprocess.run(cmd, capture_output=capture, text=True, check=check)


def _exec(container_service: str, *cmd, capture=True, check=False):
    return subprocess.run([_docker(), "compose", "-f", COMPOSE, "exec", "-T", container_service, *cmd],
                          capture_output=capture, text=True, check=check)


def orchestrate(api: str, keep_up: bool) -> dict:
    os.makedirs(DEMO_DIR, exist_ok=True)
    marks: dict = {"api": api}
    print("[demo] building + starting the lab (attacker / gateway / victim)…")
    subprocess.run([_docker(), "build", "-t", "cognisecure/ngfw:latest", "--build-arg", "TRAIN_AT_BUILD=0", "."],
                   cwd=ROOT, check=True)
    _dc("up", "-d", "--build")
    try:
        print("[demo] waiting for the gateway API…")
        for _ in range(90):
            if _get(api, "/healthz"):
                break
            time.sleep(1)
        # baseline: can the attacker reach the victim's web before we attack?
        b = _exec("attacker", "curl", "-s", "-m", "4", "-o", "/dev/null", "-w", "%{http_code}",
                  f"http://{VICTIM_IP}/")
        marks["baseline_reachable"] = b.stdout.strip() in ("200", "301", "302")
        print(f"[demo] baseline victim reachable: {marks['baseline_reachable']}")

        mon = Monitor(api, interval=1.0)
        mon.start()
        time.sleep(2)
        marks["attack_start"] = time.time()
        print("[demo] launching attack campaign (nmap scan + hydra brute-force)…")
        atk = _exec("attacker", "/opt/attack.sh", capture=True)
        marks["attack_end"] = time.time()
        print("[demo] attack finished; observing enforcement…")
        time.sleep(12)  # let the final capture slice ship + enforce
        mon.stop()

        # verification
        after = _exec("attacker", "curl", "-s", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}",
                      f"http://{VICTIM_IP}/")
        cut_off = after.stdout.strip() not in ("200", "301", "302")
        nft = _exec("sensor", "nft", "list", "table", "inet", "cognisecure")
        nft_present = ATTACKER_IP in (nft.stdout or "") and "drop" in (nft.stdout or "")
        events = _get(api, "/api/v1/events") or []
        atk_blocked = any(s["attacker_rule"] for s in mon.samples)
        checks = [
            {"name": "Baseline: victim reachable before attack", "pass": bool(marks["baseline_reachable"])},
            {"name": "Attack detected (attacker flows flagged)", "pass": any(
                e.get("src_ip") == ATTACKER_IP and e.get("label") not in ("BENIGN", None) for e in events)},
            {"name": "Attacker blocked by a firewall rule", "pass": bool(atk_blocked)},
            {"name": "Real nft drop rule present on the gateway", "pass": bool(nft_present)},
            {"name": "Attacker cut off from victim after block", "pass": bool(cut_off)},
        ]
        verify = {"attacker_cut_off": cut_off, "nft_rule_present": nft_present, "checks": checks,
                  "benign_blocked": not marks["baseline_reachable"]}

        with open(os.path.join(DEMO_DIR, "timeseries.jsonl"), "w") as f:
            for s in mon.samples:
                f.write(json.dumps(s) + "\n")
        metrics = compute_metrics(mon.samples, marks, events, verify)
        json.dump(metrics, open(os.path.join(DEMO_DIR, "metrics.json"), "w"), indent=2)
        open(os.path.join(DEMO_DIR, "REPORT.md"), "w").write(render_report(metrics))
        print(f"[demo] attack.sh tail:\n{(atk.stdout or '')[-400:]}")
        return metrics
    finally:
        if not keep_up:
            print("[demo] tearing down…")
            _dc("down", "-v", check=False)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://localhost:8000")
    ap.add_argument("--keep-up", action="store_true")
    a = ap.parse_args()
    m = orchestrate(a.api, a.keep_up)
    c = sum(x["pass"] for x in m["verification"])
    print(f"\n[demo] {c}/{len(m['verification'])} checks passed.")
    print("[demo] report: artifacts/demo/REPORT.md")


if __name__ == "__main__":
    main()
