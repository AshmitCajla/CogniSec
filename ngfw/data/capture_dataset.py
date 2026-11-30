"""Build a labelled, versioned dataset from lab sessions and public captures.

    python -m ngfw.data.capture_dataset --lab DIR --benign NAME=FILE:SPLIT ... --out DATASET_DIR

* Every flow comes from the production extractor and :class:`FeatureBuilder`, in live order.
* Labels come from the session manifest (who sent the traffic), never from how it looks.
* A whole capture belongs to one split, so related flows cannot be on both sides.
* Flows we cannot label are left out and counted, never assumed benign.
* Identical rows are removed *within* training only. Rows in later splits that also appear in
  training are counted and kept, and results are reported both with and without them.
* The manifest records the hash of every input and output, the feature version and the counts.
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
from collections import Counter, defaultdict

import numpy as np

from ..capture.pcap_flows import extract
from .features import FEATURES, PROVENANCE, VERSION, FeatureBuilder, transform
from .schema import CLASS_TO_ID, SEQ_CHANNELS, SEQ_LEN, TABULAR_FEATURES

SPLITS = ("train", "select", "calibrate", "test", "external_test")
IDLE_S = 15.0       # NGFW_FLOW_IDLE default: live flows are cut the same way


class DatasetError(ValueError):
    pass


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def label_for(flow: dict, manifest: dict) -> tuple[str, str] | None:
    """(label, source of traffic) from the manifest, or None if we cannot be sure."""
    src = flow["src_ip"]
    if src in manifest["benign_sources"]:
        return "BENIGN", "normal"
    if src in manifest["attack_sources"]:
        for a in manifest["attacks"]:
            if a["src_ip"] == src and a["start"] - 2 <= flow["ts"] <= a["end"] + 5:
                return a["label"], a["tool"]
    return None


def rows(pcap: str, labeller, capture: str, skipped: Counter) -> dict:
    """Features, sequences and labels for one capture, in live order."""
    builder = FeatureBuilder()
    X, S, L, y, tool, pair, outcome, unlabelled = [], [], [], [], [], [], [], 0
    for f in extract(pcap, idle_timeout_s=IDLE_S, skipped=skipped, as_reported=True):
        x = builder.build(f["src_ip"], f["dst_ip"], f["dst_port"], f["ts"], f["features"], f["outcome"],
                          f["dns_query"])
        got = labeller(f)
        if got is None:
            unlabelled += 1         # still context for later flows, exactly as when live
            continue
        s = np.zeros((SEQ_LEN, SEQ_CHANNELS), np.float32)
        k = len(f["packet_sizes"])      # at most SEQ_LEN
        s[:k, 0] = np.array(f["packet_sizes"]) / 1500.0
        s[:k, 1] = np.log1p(f["packet_iats_ms"]) / 10.0
        X.append(x)
        S.append(s)
        outcome.append(f["outcome"])
        L.append([float(f["features"].get(k, 0.0)) for k in TABULAR_FEATURES])    # the v1.2.0 model's inputs
        y.append(CLASS_TO_ID[got[0]])
        tool.append(got[1])
        pair.append((f["src_ip"], f["dst_ip"]))
    if not X:
        raise DatasetError(f"{capture}: no labelled flows")
    return {"X": transform(X), "S": np.stack(S), "L": np.array(L, np.float32), "y": np.array(y, np.int64), "tool": np.array(tool),
            "src": np.array([p[0] for p in pair]), "dst": np.array([p[1] for p in pair]),
            "capture": np.array([capture] * len(X)), "unlabelled": unlabelled,
            "benign_outcomes": dict(Counter(o for o, c in zip(outcome, y) if c == 0))}


def build(lab: str | None, benign: list[tuple[str, str, str]], out: str) -> dict:
    if os.path.exists(out):
        raise DatasetError(f"{out} already exists; datasets are never overwritten")
    parts: dict[str, list[dict]] = defaultdict(list)
    captures = []

    def add(name: str, split: str, pcap: str, labeller, **info) -> None:
        if split not in SPLITS:
            raise DatasetError(f"unknown split {split!r}")
        if any(c["name"] == name for c in captures):
            raise DatasetError(f"capture {name} was given twice")
        digest = sha256(pcap)
        if any(c["sha256"] == digest for c in captures):
            raise DatasetError(f"{name} is the same file as another capture")
        skipped: Counter = Counter()
        r = rows(pcap, labeller, name, skipped)
        parts[split].append(r)
        captures.append({"name": name, "split": split, "sha256": digest, "bytes": os.path.getsize(pcap),
                         "flows": len(r["y"]), "unlabelled_flows_left_out": r["unlabelled"],
                         "packets_not_inspected": dict(skipped),
                         "benign_outcomes": r["benign_outcomes"],
                         "labels_by_tool": dict(sorted(Counter(r["tool"].tolist()).items())), **info})
        print(f"{name:24} {split:14} {len(r['y'])} flows", flush=True)

    for path in sorted(glob.glob(os.path.join(lab, "*.json"))) if lab else []:
        with open(path) as f:
            m = json.load(f)
        if set(m["benign_sources"]) & set(m["attack_sources"]):
            raise DatasetError(f"{path}: an address is both benign and an attacker")
        if m["split"] != "test" and any(a["held_out"] for a in m["attacks"]):
            raise DatasetError(f"{path}: a held-out tool is outside the test split")
        add(m["session"], m["split"], path[:-5] + ".pcap", lambda fl, m=m: label_for(fl, m), kind="lab",
            network=m["network"], held_out_tools=sorted(a["tool"] for a in m["attacks"] if a["held_out"]))
        bo = captures[-1]["benign_outcomes"]
        if bo.get("one_way", 0) > 0.2 * bo.get("answered", 0):
            # this would mean a lab fault (replies from another address), not real behaviour
            raise DatasetError(f"{m['session']}: too much normal UDP was never answered: {bo}")
        missing = {a["tool"] for a in m["attacks"]} - set(captures[-1]["labels_by_tool"])
        if missing:
            raise DatasetError(f"{m['session']}: no flows from {sorted(missing)}, so its labels may be wrong")
    for name, pcap, split in benign:
        add(name, split, pcap, lambda fl: ("BENIGN", "normal"), kind="public benign capture")

    os.makedirs(out)
    files, report = {}, {}
    keys: dict[str, set] = {}
    for split in SPLITS:
        if not parts[split]:
            continue
        data = {k: np.concatenate([p[k] for p in parts[split]]) for k in ("X", "S", "L", "y", "tool", "src", "dst", "capture")}
        row = [(x.tobytes(), int(c)) for x, c in zip(np.round(data["X"], 4), data["y"])]
        before = len(row)
        if split == "train":
            first: dict = {}
            for i, r in enumerate(row):
                first.setdefault(r, i)
            keep = np.array(sorted(first.values()))
            data = {k: v[keep] for k, v in data.items()}
            row = [row[i] for i in keep]
            keys["x"] = {r[0] for r in row}
        data["seen_in_train"] = np.array([split != "train" and r[0] in keys.get("x", ()) for r in row])
        path = os.path.join(out, f"{split}.npz")
        np.savez_compressed(path, **data)
        files[f"{split}.npz"] = sha256(path)
        by_x = defaultdict(set)
        for x, c in row:
            by_x[x].add(c)
        report[split] = {
            "flows": len(row), "duplicates_removed": before - len(row),
            "also_in_train": int(data["seen_in_train"].sum()),
            "identical_features_with_different_labels": sum(len(v) > 1 for v in by_x.values()),
            "classes": dict(sorted(Counter(data["y"].tolist()).items())),
            "captures": sorted(set(data["capture"].tolist()))}
    manifest = {"feature_version": VERSION, "features": FEATURES, "provenance": dict(PROVENANCE),
                "idle_timeout_s": IDLE_S, "class_ids": CLASS_TO_ID, "captures": captures, "splits": report,
                "files": files}
    manifest["dataset_id"] = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()[:12]
    with open(os.path.join(out, "MANIFEST.json"), "w") as f:
        json.dump(manifest, f, indent=1)
    return manifest


def load(path: str) -> tuple[dict, dict]:
    """Load every split, after checking the hashes and the feature version."""
    with open(os.path.join(path, "MANIFEST.json")) as f:
        manifest = json.load(f)
    if manifest["features"] != FEATURES or manifest["feature_version"] != VERSION:
        raise DatasetError("this dataset was built with different features; rebuild it")
    out = {}
    for name, digest in manifest["files"].items():
        if sha256(os.path.join(path, name)) != digest:
            raise DatasetError(f"{name} does not match the manifest")
        with np.load(os.path.join(path, name), allow_pickle=False) as z:
            out[name[:-4]] = {k: z[k] for k in z.files}
    for a in out:       # checked again here, because this is the mistake that ruins an evaluation
        for b in out:
            if a < b and set(out[a]["capture"]) & set(out[b]["capture"]):
                raise DatasetError(f"a capture is in both {a} and {b}")
    return out, manifest


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--lab", help="folder of lab sessions")
    ap.add_argument("--benign", action="append", default=[], metavar="NAME=FILE:SPLIT")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    items = []
    for b in a.benign:
        name, rest = b.split("=", 1)
        path, split = rest.rsplit(":", 1)
        items.append((name, path, split))
    m = build(a.lab, items, a.out)
    print(json.dumps({"dataset_id": m["dataset_id"], "splits": m["splits"]}, indent=1))


if __name__ == "__main__":
    main()
