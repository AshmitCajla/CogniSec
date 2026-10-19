"""Freeze a versioned, reproducible release of the CogniSecure synthetic traffic dataset.

This turns the in-repo generator into a *publishable artifact*: fixed seeds, documented splits,
tabular + packet-sequence views, a machine-readable manifest, and checksums. The result is a
self-contained folder you can archive (Zenodo/Kaggle) and cite, and that others can benchmark
their own models against with ``scripts/dataset_benchmark.py``.

    python -m scripts.export_dataset --out dataset --train 40000 --val 8000 --test 12000

Outputs under ``<out>/cognisecure-synth-v<version>/``:
    {train,val,test}.parquet     tabular flow features + context + label
    {train,val,test}.csv         same, CSV for universal tooling
    {train,val,test}_seq.npz     packet sequences  (key "seq": [N, SEQ_LEN, SEQ_CHANNELS])
    metadata.json                schema, seeds, per-split class counts, generation params
    SHA256SUMS                   integrity for every file above
    README.md                    short pointer to the datasheet

Reproducibility: the three splits use independent, fixed seeds, so re-running produces
byte-identical tabular data (and identical sequences) on the same numpy/pandas versions.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import time

import numpy as np

from ngfw.data.schema import ATTACK_CLASSES, SEQ_CHANNELS, SEQ_LEN, TABULAR_FEATURES
from ngfw.data.synthetic import DEFAULT_MIX, SEGMENTS, TrafficGenerator

VERSION = "1.0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Independent, fixed seeds per split so train/val/test are disjoint draws yet fully reproducible.
SPLIT_SEEDS = {"train": 20250101, "val": 20250202, "test": 20250303}


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _build_split(name: str, n: int, mix: dict | None) -> tuple:
    gen = TrafficGenerator(seed=SPLIT_SEEDS[name])
    df, seqs = gen.dataset(n, mix=mix)
    # Stable column order: context first, then the documented tabular features, then label.
    ctx = ["flow_id", "ts", "src_ip", "dst_ip", "dst_port", "user", "device"]
    cols = [c for c in ctx if c in df.columns] + [c for c in TABULAR_FEATURES if c in df.columns] + ["label"]
    extra = [c for c in df.columns if c not in cols]  # TLS features etc. keep them, after the core set
    df = df[cols[:-1] + extra + ["label"]]
    return df, seqs


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=os.path.join(ROOT, "dataset"))
    ap.add_argument("--train", type=int, default=40000)
    ap.add_argument("--val", type=int, default=8000)
    ap.add_argument("--test", type=int, default=12000)
    ap.add_argument("--no-csv", action="store_true", help="skip the CSV mirror (parquet only)")
    a = ap.parse_args()

    out = os.path.join(a.out, f"cognisecure-synth-v{VERSION}")
    os.makedirs(out, exist_ok=True)
    sizes = {"train": a.train, "val": a.val, "test": a.test}

    manifest = {
        "name": "CogniSecure Synthetic Enterprise Traffic",
        "version": VERSION,
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "license": "CC-BY-4.0",
        "description": "Packet-sequence + flow-statistic + TLS-metadata network traffic with 11 "
                       "labeled classes (1 benign, 10 attack), for NIDS/NGFW research.",
        "attack_classes": ATTACK_CLASSES,
        "class_mix": DEFAULT_MIX,
        "segments": SEGMENTS,
        "schema": {
            "tabular_features": list(TABULAR_FEATURES),
            "n_tabular_features": len(TABULAR_FEATURES),
            "sequence_shape": [SEQ_LEN, SEQ_CHANNELS],
            "sequence_channels": ["signed_packet_size_over_1500", "log1p_iat_ms_over_10"],
            "label_column": "label",
            "context_columns": ["flow_id", "ts", "src_ip", "dst_ip", "dst_port", "user", "device"],
        },
        "split_seeds": SPLIT_SEEDS,
        "splits": {},
        "files": {},
        "datasheet": "docs/DATASET_DATASHEET.md",
    }

    print(f"Exporting CogniSecure-Synth v{VERSION} -> {out}")
    for name, n in sizes.items():
        df, seqs = _build_split(name, n, DEFAULT_MIX)
        pq = os.path.join(out, f"{name}.parquet")
        df.to_parquet(pq, index=False)
        npz = os.path.join(out, f"{name}_seq.npz")
        np.savez_compressed(npz, seq=seqs.astype(np.float32),
                            flow_id=df["flow_id"].to_numpy(), label=df["label"].to_numpy())
        files = [pq, npz]
        if not a.no_csv:
            csv = os.path.join(out, f"{name}.csv")
            df.to_csv(csv, index=False)
            files.append(csv)
        counts = df["label"].value_counts().to_dict()
        manifest["splits"][name] = {"rows": int(len(df)), "class_counts": {k: int(v) for k, v in counts.items()}}
        print(f"  {name:5s}: {len(df):>6} rows  seq{seqs.shape}  -> {', '.join(os.path.basename(f) for f in files)}")

    # metadata + checksums (checksum metadata.json itself last so it covers everything else).
    meta_path = os.path.join(out, "metadata.json")
    readme = os.path.join(out, "README.md")
    with open(readme, "w") as f:
        f.write(f"# CogniSecure-Synth v{VERSION}\n\n"
                "Synthetic enterprise network traffic for NIDS/NGFW research — 11 labeled classes "
                "with packet sequences, flow statistics and TLS metadata.\n\n"
                "- Full documentation: see `docs/DATASET_DATASHEET.md` in the source repository.\n"
                "- Load & benchmark: `python -m scripts.dataset_benchmark --dataset <this-folder>`.\n"
                "- License: CC-BY-4.0.\n")
    with open(meta_path, "w") as f:
        json.dump(manifest, f, indent=2)

    sums = {}
    for fn in sorted(os.listdir(out)):
        p = os.path.join(out, fn)
        if os.path.isfile(p) and fn != "SHA256SUMS":
            sums[fn] = _sha256(p)
    manifest["files"] = sums
    with open(meta_path, "w") as f:         # rewrite metadata with file hashes included
        json.dump(manifest, f, indent=2)
    sums["metadata.json"] = _sha256(meta_path)
    with open(os.path.join(out, "SHA256SUMS"), "w") as f:
        for fn in sorted(sums):
            f.write(f"{sums[fn]}  {fn}\n")

    total = sum(s["rows"] for s in manifest["splits"].values())
    print(f"\nDone: {total} flows across {len(sizes)} splits, {len(sums)} files, "
          f"manifest + SHA256SUMS written.\n-> {out}")


if __name__ == "__main__":
    main()
