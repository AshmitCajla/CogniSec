"""Baseline: Suricata with the Emerging Threats Open ruleset on the same recorded sessions.

    python scripts/baseline_suricata.py prepare --work DIR          # pin image, fetch ET Open, build rules
    python scripts/baseline_suricata.py run --work DIR --lab LAB_DIR --ctu27 FILE --ctu20 FILE
    python scripts/baseline_suricata.py compare                     # writes results.json and comparison.json

Everything is offline (`suricata -r capture.pcap`); nothing is sent on a network except the ruleset
download in `prepare`. CogniSecure's detection code is not used or changed: its saved results are read
from artifacts/experiments/.

Three Suricata configurations are run on every capture:

  as_shipped   the image's default suricata.yaml, the capture as recorded.
  fixed_input  the same default suricata.yaml, but (1) packets the lab recorded with a 256-byte snap
               length are padded with zero bytes back to their original length, and (2) checksum
               validation is off (`-k none`). Without (1) Suricata's decoder discards every truncated
               packet ("SURICATA IPv4/IPv6 truncated packet"), about two thirds of the lab traffic.
               Without (2) it discards packets whose checksum the capture host's veth offload left
               unfilled. Padding keeps the first 256 bytes of every frame exactly; payload past that is
               zeros, so signatures that look deeper than ~200 payload bytes cannot match (this favours
               neither side: CogniSecure saw the same truncated captures). The CTU captures were
               recorded with a full snap length and are not changed by the padding.
  internal     fixed_input plus `EXTERNAL_NET: any` (the commented alternative in the default
               suricata.yaml, used when the threats to watch are inside the network). The lab's attackers
               (10.72.0.0/16) are inside the default HOME_NET (10.0.0.0/8), so rules written as
               `$EXTERNAL_NET -> $HOME_NET` cannot match them unless EXTERNAL_NET is widened.

Matching follows scripts/replay_rules.py: an attack run is one (session, attack source) whose source was
used by one tool only; it is caught if Suricata raised at least one alert in which the attack source is
the source or the destination. A normal source is counted if it appears in any alert the same way.
Counts are given three times: with every enabled rule; with ET Open signatures only (excluding Suricata's
own decoder/stream/protocol anomaly rules, "SURICATA ...", which fire on the capture artifacts: unfilled
checksums and zero padding); and with ET Open signatures other than the informational INFO, HUNTING,
POLICY and ICMP-ping families ("et_threat").

    python scripts/baseline_suricata.py chart --out FIG.png      # the report's comparison figure
"""
import argparse
import collections
import glob
import gzip
import hashlib
import ipaddress
import json
import os
import shutil
import struct
import subprocess
import sys
import time
import urllib.request

IMAGE = "jasonish/suricata:8.0.2"
IMAGE_DIGEST = "sha256:8265743d05e225ed0a83c9223ec25fb2eeb019098e1f3d0c5d53a1db4d4d3559"
ET_URL = "https://rules.emergingthreats.net/open/suricata-8.0.2/emerging.rules.tar.gz"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "artifacts", "experiments", "baseline-suricata")
CONFIGS = {
    "as_shipped": {"pad": False, "args": []},
    "fixed_input": {"pad": True, "args": ["-k", "none"]},
    "internal": {"pad": True, "args": ["-k", "none", "--set", "vars.address-groups.EXTERNAL_NET=any"]},
}
SESSIONS = ("r3test-", "r4test-")
NEW_TOOLS_R4 = ["dns_tunnel_txt", "http_keepalive_flood", "medusa_ssh", "nmap_ack", "nmap_xmas",
                "py_slow_read", "py_udp_scan", "py_udp_spray"]


def ip(s: str) -> str:
    return ipaddress.ip_address(s).compressed


def sh(cmd: list[str]) -> str:
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


# ---------------------------------------------------------------------------------------- prepare

def prepare(work: str) -> None:
    os.makedirs(work, exist_ok=True)
    sh(["docker", "pull", IMAGE])
    digests = sh(["docker", "image", "inspect", IMAGE, "--format", "{{json .RepoDigests}}"])
    if IMAGE_DIGEST not in digests:
        sys.exit(f"{IMAGE} has digest {digests.strip()}, expected {IMAGE_DIGEST}")
    src, rules = os.path.join(work, "etopen"), os.path.join(work, "rules")
    os.makedirs(src, exist_ok=True)
    os.makedirs(rules, exist_ok=True)
    tar = os.path.join(src, "emerging.rules.tar.gz")
    urllib.request.urlretrieve(ET_URL, tar)
    with urllib.request.urlopen(ET_URL.rsplit("/", 1)[0] + "/version.txt") as r:
        et_version = r.read().decode().strip()
    log = subprocess.run(["docker", "run", "--rm", "-v", f"{src}:/src:ro", "-v", f"{rules}:/var/lib/suricata/rules",
                          IMAGE, "suricata-update", "--no-test", "--no-reload", "--url", "file:///src/emerging.rules.tar.gz"],
                         check=True, capture_output=True, text=True)
    summary = next((ln.split("--", 1)[1].strip() for ln in (log.stdout + log.stderr).splitlines() if "Writing rules to" in ln), "")
    meta = {"image": IMAGE, "image_digest": IMAGE_DIGEST,
            "suricata_version": sh(["docker", "run", "--rm", IMAGE, "suricata", "-V"]).strip(),
            "ruleset": "Emerging Threats Open", "ruleset_url": ET_URL, "ruleset_version": et_version,
            "ruleset_sha256": hashlib.sha256(open(tar, "rb").read()).hexdigest(),
            "ruleset_downloaded": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "suricata_update": summary, "suricata_yaml": "image default (/etc/suricata/suricata.yaml)"}
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "versions.json"), "w") as f:
        json.dump(meta, f, indent=1)
    print(json.dumps(meta, indent=1))


# -------------------------------------------------------------------------------------------- run

def pad_pcap(src: str, dst: str) -> dict:
    """Copy a classic pcap, padding every truncated record with zero bytes up to its original length."""
    padded = total = 0
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        head = fi.read(24)
        magic = head[:4]
        end = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}.get(magic)
        if end is None:
            raise ValueError(f"{src}: not a classic pcap")
        fo.write(head[:16] + struct.pack(end + "I", 262144) + head[20:])     # raise the snap length
        while True:
            rec = fi.read(16)
            if len(rec) < 16:
                break
            ts, frac, incl, orig = struct.unpack(end + "IIII", rec)
            data = fi.read(incl)
            total += 1
            if orig > incl:
                padded += 1
                data += b"\0" * (orig - incl)
            fo.write(struct.pack(end + "IIII", ts, frac, len(data), orig) + data)
    return {"packets": total, "padded": padded}


def summarize_eve(path: str) -> dict:
    alerts: collections.Counter = collections.Counter()
    no_ip: collections.Counter = collections.Counter()
    stats = {}
    with open(path) as f:
        for line in f:
            if '"event_type":"alert"' not in line and '"event_type":"stats"' not in line:
                continue
            e = json.loads(line)
            if e["event_type"] == "stats":
                stats = e["stats"]
                continue
            a = e["alert"]
            if "src_ip" not in e:
                no_ip[(a["signature_id"], a["signature"])] += 1
                continue
            alerts[(ip(e["src_ip"]), ip(e["dest_ip"]), a["signature_id"], a["signature"], a.get("category", ""))] += 1
    dec = stats.get("decoder", {})
    return {"alerts": [{"src": s, "dst": d, "sid": sid, "signature": sig, "category": cat, "count": n}
                       for (s, d, sid, sig, cat), n in sorted(alerts.items())],
            "alerts_without_addresses": [{"sid": sid, "signature": sig, "count": n} for (sid, sig), n in sorted(no_ip.items())],
            "decoder": {k: dec.get(k) for k in ("pkts", "invalid", "ipv4", "ipv6", "tcp", "udp")},
            "tcp_invalid_checksum": stats.get("tcp", {}).get("invalid_checksum")}


def run_one(work: str, config: str, name: str, pcap: str) -> None:
    dest = os.path.join(OUT, "alerts", config, name + ".json.gz")
    if os.path.exists(dest):
        return
    tmp = os.path.join(work, "tmp", config, name)
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp)
    cfg = CONFIGS[config]
    extra = {}
    if cfg["pad"]:
        extra["padding"] = pad_pcap(pcap, os.path.join(tmp, "input.pcap"))
        mount, inside = tmp, "/data/input.pcap"
    else:
        mount, inside = os.path.dirname(pcap), "/data/" + os.path.basename(pcap)
    logs = os.path.join(tmp, "logs")
    os.makedirs(logs)
    t = time.time()
    subprocess.run(["docker", "run", "--rm", "-v", f"{mount}:/data:ro", "-v", f"{os.path.join(work, 'rules')}:/var/lib/suricata/rules:ro",
                    "-v", f"{logs}:/out", IMAGE, "suricata", "-r", inside, "-l", "/out", *cfg["args"]],
                   check=True, capture_output=True)
    s = summarize_eve(os.path.join(logs, "eve.json"))
    s.update(extra, capture=name, config=config, command_args=cfg["args"], seconds=round(time.time() - t, 1))
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with gzip.open(dest, "wt") as f:
        json.dump(s, f, indent=0)
    shutil.rmtree(tmp)
    print(config, name, s["seconds"], "s", sum(a["count"] for a in s["alerts"]), "alerts", flush=True)


def run(a) -> None:
    caps = [(os.path.basename(p)[:-5], p[:-5] + ".pcap") for p in sorted(glob.glob(os.path.join(a.lab, "*.json")))
            if os.path.basename(p).startswith(SESSIONS)]
    caps += [("ctu-normal-27", a.ctu27), ("ctu-normal-20", a.ctu20)]
    for config in a.configs.split(","):
        for name, pcap in caps:
            run_one(a.work, config, name, pcap)


# ---------------------------------------------------------------------------------------- compare

def is_et(sig: str) -> bool:
    return not sig.startswith("SURICATA ")


INFORMATIONAL = ("ET INFO ", "ET HUNTING ", "ET POLICY ", "GPL ICMP ")


def is_threat(sig: str) -> bool:
    """ET Open signatures other than the informational families (INFO, HUNTING, POLICY, ICMP ping)."""
    return is_et(sig) and not sig.startswith(INFORMATIONAL)


def lab_metrics(lab: str, config: str, prefix: str) -> dict:
    caught, runs, sigs = collections.Counter(), collections.Counter(), collections.defaultdict(collections.Counter)
    caught_et, caught_th = collections.Counter(), collections.Counter()
    per_run, normal_hit, normal_hit_et, normal_hit_th, normal_slots, sessions = [], [], [], [], 0, 0
    for mpath in sorted(glob.glob(os.path.join(lab, prefix + "*.json"))):
        m = json.load(open(mpath))
        al = json.load(gzip.open(os.path.join(OUT, "alerts", config, m["session"] + ".json.gz"), "rt"))["alerts"]
        sessions += 1
        by_ip, by_ip_et, by_ip_th = collections.defaultdict(set), collections.defaultdict(set), collections.defaultdict(set)
        for x in al:
            for who in (x["src"], x["dst"]):
                by_ip[who].add(x["signature"])
                if is_et(x["signature"]):
                    by_ip_et[who].add(x["signature"])
                if is_threat(x["signature"]):
                    by_ip_th[who].add(x["signature"])
        benign = {ip(b) for b in m["benign_sources"]}
        normal_slots += len(benign)
        normal_hit += [[m["session"], b, sorted(by_ip[b])] for b in sorted(benign) if by_ip[b]]
        normal_hit_et += [[m["session"], b, sorted(by_ip_et[b])] for b in sorted(benign) if by_ip_et[b]]
        normal_hit_th += [[m["session"], b, sorted(by_ip_th[b])] for b in sorted(benign) if by_ip_th[b]]
        tools = collections.defaultdict(set)
        for atk in m["attacks"]:
            tools[ip(atk["src_ip"])].add(atk["tool"])
        for src, names in sorted(tools.items()):
            if len(names) > 1:
                continue
            tool = next(iter(names))
            runs[tool] += 1
            caught[tool] += bool(by_ip[src])
            caught_et[tool] += bool(by_ip_et[src])
            caught_th[tool] += bool(by_ip_th[src])
            sigs[tool].update(by_ip[src])
            per_run.append({"capture": m["session"], "src": src, "tool": tool, "alerted": bool(by_ip[src]),
                            "alerted_et_only": bool(by_ip_et[src]), "alerted_et_threat": bool(by_ip_th[src]),
                            "signatures": sorted(by_ip[src])})
    return {"sessions": sessions,
            "by_tool": {t: {"runs": runs[t], "caught": caught[t], "caught_et_only": caught_et[t], "caught_et_threat": caught_th[t],
                            "signatures": dict(sorted(sigs[t].items(), key=lambda kv: (-kv[1], kv[0])))} for t in sorted(runs)},
            "normal_source_slots": normal_slots,
            "normal_sources_alerted": len(normal_hit), "normal_sources_alerted_et_only": len(normal_hit_et),
            "normal_sources_alerted_et_threat": len(normal_hit_th),
            "normal_sources_alerted_et_only_list": normal_hit_et, "runs": per_run}


def ctu_metrics(config: str, name: str) -> dict:
    s = json.load(gzip.open(os.path.join(OUT, "alerts", config, name + ".json.gz"), "rt"))
    al = s["alerts"]
    total = sum(x["count"] for x in al) + sum(x["count"] for x in s["alerts_without_addresses"])
    et = [x for x in al if is_et(x["signature"])]
    threat = sum(x["count"] for x in al if is_threat(x["signature"]))
    by_sig = collections.Counter()
    for x in et:
        by_sig[x["signature"]] += x["count"]
    hosts = {x["src"] for x in et} | {x["dst"] for x in et}
    private = sorted(h for h in hosts if ipaddress.ip_address(h).is_private)
    return {"alerts_all_rules": total, "alerts_et_only": sum(x["count"] for x in et), "alerts_et_threat": threat,
            "distinct_et_signatures": len(by_sig), "et_signatures": dict(sorted(by_sig.items(), key=lambda kv: (-kv[1], kv[0]))),
            "private_hosts_in_et_alerts": private,
            "decoder": s["decoder"]}


def cognisecure() -> dict:
    exp = os.path.join(ROOT, "artifacts", "experiments")
    r4 = json.load(open(os.path.join(exp, "rules", "round-4-rules-ff8eb46.json")))["lab"]
    r3 = json.load(open(os.path.join(exp, "rules", "v2.0.0-rc2-r3.json")))["lab"]
    real = json.load(open(os.path.join(exp, "rules", "v2.0.0-rc2-real.json")))["captures"]
    runs = json.load(open(os.path.join(exp, "round-4", "runs.json")))
    res = json.load(open(os.path.join(exp, "round-4", "results.json")))
    shipped = res["current_model"]["version"]
    # rules + AI per run: rules caught that source in that session, or the shipped model raised at least
    # runs.json's run_alerts_needed alerting flows from it (the count used in docs/AI_MODEL_VALIDATION.md).
    rules_by_tool = {t: v for t, v in r4["attack_runs_caught"].items()}
    ai_runs = collections.defaultdict(lambda: {"runs": 0, "model": 0})
    for r in runs["runs"]:
        ai_runs[r["tool"]]["runs"] += 1
        ai_runs[r["tool"]]["model"] += bool(r[shipped]["detected"])
    return {"rules_r4": {t: {"caught": v["caught"], "runs": v["runs"]} for t, v in rules_by_tool.items()},
            "rules_r3": {t: {"caught": v["caught"], "runs": v["runs"]} for t, v in r3["attack_runs_caught"].items()},
            "rules_normal": {"r4test": [len(r4["normal_sources_blocked_or_limited"]) + len(r4["normal_sources_alerted_only"]), r4["normal_source_slots"]],
                             "r3test": [len(r3["normal_sources_blocked_or_limited"]) + len(r3["normal_sources_alerted_only"]), r3["normal_source_slots"]]},
            "rules_ctu_decisions": {k: len(v["decisions"]) for k, v in real.items()},
            "model_r4_runs": dict(ai_runs), "shipped_model": shipped, "run_alerts_needed": runs["run_alerts_needed"],
            "model_runs_json": runs["runs"],
            "model_ctu27_false_alarm_flows": {v: {"fp": res["current_model"]["results"][f"external_test/{v}"]["fp"],
                                                  "flows": res["current_model"]["results"][f"external_test/{v}"]["flows"]}
                                              for v in ("normal", "cold")}}


def compare(a) -> None:
    cs = cognisecure()
    # The saved rule replay counts per tool, not per run. In round 4 every tool was caught by the rules in
    # all of its runs or in none, so the per-run rule result follows exactly from the per-tool count; a tool
    # caught in some runs only would make it unknown, and the script stops rather than guess.
    def rules_caught(tool: str) -> bool:
        v = cs["rules_r4"][tool]
        if 0 < v["caught"] < v["runs"]:
            sys.exit(f"rules caught {tool} in {v['caught']} of {v['runs']} runs: per-run result unknown")
        return v["caught"] == v["runs"]
    out = {"versions": json.load(open(os.path.join(OUT, "versions.json"))), "configs": {}}
    for config in a.configs.split(","):
        r4m, r3m = lab_metrics(a.lab, config, "r4test-"), lab_metrics(a.lab, config, "r3test-")
        out["configs"][config] = {"r4test": r4m, "r3test": r3m,
                                  "ctu-normal-27": ctu_metrics(config, "ctu-normal-27"),
                                  "ctu-normal-20": ctu_metrics(config, "ctu-normal-20")}

    # per-run join for r4test: Suricata vs CogniSecure rules vs CogniSecure rules + model
    table = []
    need = cs["run_alerts_needed"]
    for r in cs["model_runs_json"]:
        key = (r["capture"], ip(r["src"]))
        row = {"capture": r["capture"], "src": key[1], "tool": r["tool"], "new_tool": r["tool"] in NEW_TOOLS_R4,
               "cognisecure_rules": rules_caught(r["tool"]),
               "cognisecure_model": bool(r[cs["shipped_model"]]["detected"])}
        row["cognisecure_rules_or_model"] = row["cognisecure_rules"] or row["cognisecure_model"]
        for config, v in out["configs"].items():
            s = next((x for x in v["r4test"]["runs"] if (x["capture"], x["src"]) == key), None)
            row[f"suricata_{config}"] = s["alerted"] if s else None
            row[f"suricata_{config}_et_only"] = s["alerted_et_only"] if s else None
            row[f"suricata_{config}_et_threat"] = s["alerted_et_threat"] if s else None
        table.append(row)
    out["r4test_runs"] = table
    out["cognisecure"] = {k: v for k, v in cs.items() if k != "model_runs_json"}
    out["matching"] = ("attack run = (session, source used by one tool); Suricata catches it if any alert has the source "
                       "as src or dest; CogniSecure model catches it if >= %d alerting flows (runs.json)" % need)

    def tally(rows, col):
        return sum(bool(r[col]) for r in rows), len(rows)
    summ = {}
    for group, rows in (("r4_new_tools", [r for r in table if r["new_tool"]]), ("r4_known_tools", [r for r in table if not r["new_tool"]])):
        summ[group] = {c: tally(rows, c) for c in table[0] if c.startswith(("cognisecure_", "suricata_"))}
    out["summary"] = summ
    with open(os.path.join(OUT, "results.json"), "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(summ, indent=1))


def chart(a) -> None:
    """One bar chart in the style of the report's figures (Submission_Drafts/source/figs.py)."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.family": "serif", "font.serif": ["Times New Roman", "Times", "DejaVu Serif"], "font.size": 11})
    GREY, GREEN, BLUE, ORANGE = "#8c8c8c", "#3a8a4f", "#2f5d8a", "#d9822b"
    r = json.load(open(os.path.join(OUT, "results.json")))
    s = r["summary"]
    groups = [("r4_new_tools", "8 never-seen tools"), ("r4_known_tools", "Known tools")]
    series = [("suricata_as_shipped_et_only", "Suricata + ET Open signatures, as shipped", GREY),
              ("suricata_internal_et_only", "Suricata + ET Open signatures, padded input,\n-k none, EXTERNAL_NET any", BLUE),
              ("cognisecure_rules", "CogniSecure rules", ORANGE),
              ("cognisecure_rules_or_model", "CogniSecure rules + AI", GREEN)]
    fig, ax = plt.subplots(figsize=(6.8, 3.6))
    w = 0.2
    for j, (col, label, color) in enumerate(series):
        for i, (g, _) in enumerate(groups):
            got, n = s[g][col]
            x = i + (j - 1.5) * w
            ax.bar(x, 100 * got / n, w, color=color, label=label if i == 0 else None)
            ax.text(x, 100 * got / n + 1.5, f"{got}/{n}", ha="center", fontsize=8)
    ax.set_xticks(range(len(groups)))
    ax.set_xticklabels([g[1] for g in groups])
    ax.set_ylim(0, 112)
    ax.set_ylabel("Attack runs alerted on (%)")
    nm = r["configs"]["internal"]["r4test"]
    ax.set_title("Round 4 test sessions, same packets. Normal sources alerted (of %d): blue %d, CogniSecure %d"
                 % (nm["normal_source_slots"], nm["normal_sources_alerted_et_only"], r["cognisecure"]["rules_normal"]["r4test"][0]),
                 fontsize=9)
    ax.legend(fontsize=7.5, loc="upper left", bbox_to_anchor=(1.0, 1.0), frameon=False)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(a.out, dpi=200)
    plt.close(fig)
    print(a.out)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("--work", required=True)
    p = sub.add_parser("run")
    p.add_argument("--work", required=True)
    p.add_argument("--lab", required=True)
    p.add_argument("--ctu27", required=True)
    p.add_argument("--ctu20", required=True)
    p.add_argument("--configs", default=",".join(CONFIGS))
    p = sub.add_parser("compare")
    p.add_argument("--lab", required=True)
    p.add_argument("--configs", default=",".join(CONFIGS))
    p = sub.add_parser("chart")
    p.add_argument("--out", required=True)
    a = ap.parse_args()
    if a.cmd == "prepare":
        prepare(a.work)
    elif a.cmd == "run":
        run(a)
    elif a.cmd == "chart":
        chart(a)
    else:
        compare(a)


if __name__ == "__main__":
    main()
