"""
Rebuild the 31-class master dataset from the per-scenario CSV exports in the
iot-wsn repository (Perception / Network / Application layer folders).

Rules
-----
* Each attack folder has an attack-phase subfolder ("after attack", "afater attack",
  "attack results", ...) and a baseline subfolder (any name containing "base").
* Attack-phase records get the attack's class label; baseline records get "Normal".
* Only the seven Wireshark fields are kept (No., Time, Source, Destination,
  Protocol, Length, Info); extra columns found in a few exports are dropped.
* Provenance columns Layer, Scenario, Phase and Capture are added so that
  scenario- or capture-aware splits are possible later. The training notebook
  only reads the six features and Label, so these columns do not affect it.
* SAFETY CHECK: if a CSV is byte-identical to another CSV (the same capture
  exported twice), the copy in a baseline folder is EXCLUDED, because it would
  put identical records under two different labels. Every exclusion is reported.

Usage
-----
    python build_master_dataset.py --root path/to/extracted/repo --out Master_WSN_Dataset.csv
"""

import argparse
import hashlib
import os
import sys

import pandas as pd

FIELDS = ["No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"]

# Folder-name fragment -> class label used in the manuscript
CLASS_MAP = {
    "Collision": "Collision",
    "De-synchronization": "De-synchronization",
    "Deceptive Jammer": "Deceptive jamming",
    "Eavesdropping": "Eavesdropping",
    "Energy Exhaustion": "Energy exhaustion",
    "Jammer Radio": "Constant jamming",
    "MAC Spoofing": "MAC spoofing",
    "Random Jamming": "Random jamming",
    "Reactive Jamming": "Reactive jamming",
    "Unfairness": "Unfairness",
    "Blackhole": "Blackhole",
    "Decreased Rank": "Decreased rank",
    "Hello Flood": "Hello flood",
    "Increased Rank": "Increased rank",
    "Routing Replay": "Routing replay",
    "Selective Forwarding": "Selective forwarding",
    "Sinkole": "Sinkhole",
    "Sinkhole": "Sinkhole",
    "Sybil": "Sybil",
    "Version Number": "Version number modification",
    "Wormhole": "Wormhole",
    "Application-Level DoS": "Application-level DoS",
    "Buffer Overflow": "Buffer overflow",
    "Data Replay": "Data replay",
    "Falsification": "Data falsification",
    "FOTA": "FOTA hijacking",
    "Malicious Code": "Malicious code injection",
    "Message Forgery": "Message forgery",
    "Repudiation": "Repudiation",
    "Time Synchronization": "Time synchronization",
    "Brute Force": "Brute force",
}


def class_for(folder):
    for key, label in CLASS_MAP.items():
        if key.lower() in folder.lower():
            return label
    raise ValueError(f"No class mapping for folder: {folder}")


def md5(path):
    h = hashlib.md5()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True, help="folder containing the three layer folders")
    ap.add_argument("--out", default="Master_WSN_Dataset.csv")
    args = ap.parse_args()

    entries = []
    for layer in sorted(os.listdir(args.root)):
        lpath = os.path.join(args.root, layer)
        if not os.path.isdir(lpath) or "layer" not in layer.lower():
            continue
        for scen in sorted(os.listdir(lpath)):
            spath = os.path.join(lpath, scen)
            if not os.path.isdir(spath):
                continue  # skips the duplicate nested .zip archives
            label = class_for(scen)
            for phase_dir in sorted(os.listdir(spath)):
                ppath = os.path.join(spath, phase_dir)
                if not os.path.isdir(ppath):
                    continue
                phase = "baseline" if "base" in phase_dir.lower() else "attack"
                csvs = [f for f in os.listdir(ppath) if f.lower().endswith(".csv")]
                if len(csvs) != 1:
                    sys.exit(f"Expected exactly one CSV in {ppath}, found {csvs}")
                entries.append({
                    "layer": layer.split()[0].capitalize(),
                    "scenario": label,
                    "phase": phase,
                    "path": os.path.join(ppath, csvs[0]),
                })

    # Duplicate-capture check
    for e in entries:
        e["md5"] = md5(e["path"])
    by_hash = {}
    for e in entries:
        by_hash.setdefault(e["md5"], []).append(e)
    excluded = []
    for group in by_hash.values():
        if len(group) > 1:
            print("WARNING: identical CSV exported more than once:")
            for e in group:
                print(f"   [{e['phase']}] {e['scenario']}: {e['path']}")
            for e in group:
                if e["phase"] == "baseline":
                    excluded.append(e)
    for e in excluded:
        print(f"EXCLUDED duplicate baseline capture: {e['path']}")
        entries.remove(e)

    frames = []
    for i, e in enumerate(entries):
        df = pd.read_csv(e["path"], low_memory=False)
        missing = [c for c in FIELDS if c not in df.columns]
        if missing:
            sys.exit(f"{e['path']} lacks columns {missing}")
        df = df[FIELDS].copy()
        df["Label"] = "Normal" if e["phase"] == "baseline" else e["scenario"]
        df["Layer"] = "Normal" if e["phase"] == "baseline" else e["layer"]
        df["Scenario"] = e["scenario"]
        df["Phase"] = e["phase"]
        df["Capture"] = f"{e['scenario']}|{e['phase']}"
        frames.append(df)
        print(f"{len(df):>8,}  {df['Label'].iat[0]:<28} <- {e['path']}")

    master = pd.concat(frames, ignore_index=True)
    master.to_csv(args.out, index=False)

    print("\nRecords per class:")
    print(master["Label"].value_counts().to_string())
    print("\nRecords per layer:")
    print(master["Layer"].value_counts().to_string())
    print(f"\nClasses: {master['Label'].nunique()}   Total records: {len(master):,}")
    print(f"Saved {args.out}")


if __name__ == "__main__":
    main()
