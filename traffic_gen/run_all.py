#!/usr/bin/env python3
"""Sequential, resumable driver for the fixed live scenario matrix."""
import argparse
import os
import subprocess
import sys
import time
from typing import List, Tuple

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from traffic_gen.run_traffic_matrix import OUTPUT, SCENARIOS

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pause", type=int, default=20, help="seconds between completed runs")
    parser.add_argument("--dry-run", action="store_true", help="print the execution order without importing Mininet")
    args = parser.parse_args()
    if args.pause < 0:
        parser.error("--pause must be non-negative")
    results: List[Tuple[str, str]] = []
    runner = os.path.join(os.path.dirname(__file__), "run_traffic_matrix.py")
    for index, scenario in enumerate(SCENARIOS, 1):
        run_id = scenario["run_id"]
        csv_path = os.path.join(OUTPUT, run_id + ".csv")
        manifest_path = os.path.join(OUTPUT, "manifest_" + run_id + ".json")
        if not args.dry_run and os.path.isfile(csv_path) and os.path.isfile(manifest_path):
            print("[%02d/%02d] %s SKIPPED (CSV and manifest exist)" % (index, len(SCENARIOS), run_id), flush=True)
            results.append((run_id, "skipped"))
            continue
        print("[%02d/%02d] %s %s" % (index, len(SCENARIOS), run_id, "PLAN" if args.dry_run else "RUNNING"), flush=True)
        if args.dry_run:
            results.append((run_id, "done"))
            continue
        try:
            result = subprocess.run([sys.executable, runner, "--only", run_id], check=False, start_new_session=True)
            if result.returncode != 0:
                raise RuntimeError("runner exited %d" % result.returncode)
            if not (os.path.isfile(csv_path) and os.path.isfile(manifest_path)):
                raise RuntimeError("runner did not produce both CSV and manifest")
            results.append((run_id, "done"))
        except Exception as exc:
            print("[%02d/%02d] %s FAILED: %s" % (index, len(SCENARIOS), run_id, exc), flush=True)
            cleanup = subprocess.run(["mn", "-c"], check=False)
            print("cleanup: mn -c exit=%d" % cleanup.returncode, flush=True)
            results.append((run_id, "failed"))
        if index != len(SCENARIOS) and args.pause:
            time.sleep(args.pause)
    print("\nRun summary")
    for run_id, state in results:
        print("%-28s %s" % (run_id, state.upper()))
    failed = [item for item in results if item[1] == "failed"]
    print("DONE=%d SKIPPED=%d FAILED=%d" % (sum(s == "done" for _, s in results), sum(s == "skipped" for _, s in results), len(failed)))
    return 1 if failed else 0

if __name__ == "__main__":
    raise SystemExit(main())
