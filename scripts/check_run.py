#!/usr/bin/env python3
"""Check collector data against an orchestrator-owned ground-truth manifest."""
import argparse
import os
import pandas as pd
from phase15_common import label_frame, load_manifest

def check(run_id: str, data_dir: str = "data/real_mininet") -> bool:
    csv_path = os.path.join(data_dir, run_id + ".csv")
    try:
        frame = pd.read_csv(csv_path)
        manifest = load_manifest(run_id, data_dir)
    except Exception as exc:
        print("FAIL: %s" % exc)
        return False
    attack_type = manifest.get("attack_type")
    start, stop = manifest.get("attack_start_ts"), manifest.get("attack_stop_ts")
    labels = label_frame(frame, manifest)
    positives = int(labels.sum())
    print("Run: %s | attack_type=%s | label=1 rows=%d" % (run_id, attack_type, positives))
    if attack_type in (None, "none"):
        if start is not None or stop is not None:
            print("FAIL: benign run must have null attack timestamps")
            return False
    else:
        timestamps = pd.to_numeric(frame.get("timestamp"), errors="coerce").dropna()
        if start is None or stop is None or float(start) > float(stop):
            print("FAIL: attack manifest has invalid timestamps")
            return False
        if timestamps.empty or float(start) < timestamps.min() or float(stop) > timestamps.max():
            print("FAIL: attack window is not fully inside CSV time range")
            return False
        if not ((timestamps >= float(start)) & (timestamps <= float(stop))).any():
            print("FAIL: attack window contains no sampled rows")
            return False
        if positives == 0:
            print("FAIL: attack labels contain no positive rows")
            return False
    print("PASS")
    return True

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("run_id")
    parser.add_argument("--data-dir", default="data/real_mininet")
    args = parser.parse_args()
    return 0 if check(args.run_id, args.data_dir) else 1

if __name__ == "__main__": raise SystemExit(main())
