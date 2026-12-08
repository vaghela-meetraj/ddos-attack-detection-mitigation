#!/usr/bin/env python3
"""
Automated Experimental Matrix Runner for Adaptive SDN Monitoring.
Executes the full test matrix (3 traffic patterns x 3-5 strategies),
cleans up virtual interfaces between runs, and triggers automated plotting.
Python 3.9 compatible.
"""

import argparse
import os
import shutil
import subprocess
import sys
import time
from typing import Optional

ROOT = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(ROOT)
PYTHON_EXE = sys.executable

try:
    from adaptive_monitoring.logic import ALL_PATTERNS, CORE_PATTERNS, CONGESTION_THRESHOLD, EXTENDED_PATTERNS
except ImportError:
    from logic import ALL_PATTERNS, CORE_PATTERNS, CONGESTION_THRESHOLD, EXTENDED_PATTERNS

CORE_STRATEGIES = ["fixed_1", "threshold", "adaptive"]
FULL_STRATEGIES = ["fixed_0.5", "fixed_1", "fixed_2", "threshold", "adaptive"]
TRAFFIC_PATTERNS = list(CORE_PATTERNS)


def _find_python_with_module(module_name: str, fallback: str = PYTHON_EXE) -> str:
    """Return the first Python interpreter able to import ``module_name``."""
    candidates = [
        PYTHON_EXE,
        "/usr/bin/python3",
        shutil.which("python3"),
        os.path.join(REPO_ROOT, "venv", "bin", "python"),
    ]
    seen = set()
    for exe in candidates:
        if not exe or exe in seen or not os.path.isfile(exe):
            continue
        seen.add(exe)
        try:
            chk = subprocess.run(
                [exe, "-c", f"import {module_name}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            if chk.returncode == 0:
                return exe
        except Exception:
            continue
    return fallback


def clean_mininet() -> None:
    """Clean virtual links and ovs bridges safely WITHOUT killing the Ryu controller."""
    try:
        for proc in ("iperf3", "ping", "hping3"):
            subprocess.run(["killall", "-9", proc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["pkill", "-9", "-f", proc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for i in range(1, 7):
            subprocess.run(["ovs-vsctl", "--if-exists", "del-br", "s%d" % i], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # Delete any lingering virtual ethernet interfaces to prevent RTNETLINK File exists
        res = subprocess.run(["ip", "-o", "link", "show"], stdout=subprocess.PIPE, text=True)
        for line in res.stdout.splitlines():
            parts = line.split(":")
            if len(parts) >= 2:
                intf = parts[1].strip().split("@")[0]
                if any(intf.startswith(p) for p in ("s1-", "s2-", "s3-", "s4-", "s5-", "s6-", "h1-", "h2-", "h3-", "h4-")):
                    subprocess.run(["ip", "link", "delete", intf], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass


def run_experiment_cell(
    run_id: str,
    strategy: str,
    pattern: str,
    duration: int = 30,
    capacity_mbps: float = 10.0,
    burst_duration: int = None,
    congestion_threshold: float = CONGESTION_THRESHOLD,
    seed: int = 42,
    mininet_python: Optional[str] = None,
) -> bool:
    """Execute a single test cell via run_experiment.py with inter-cell stabilization."""
    clean_mininet()
    time.sleep(2.0)

    py_exe = mininet_python or _find_python_with_module("mininet.net")
    cmd = [
        py_exe,
        os.path.join(ROOT, "run_experiment.py"),
        "--run-id", run_id,
        "--strategy", strategy,
        "--pattern", pattern,
        "--duration", str(duration),
        "--capacity-mbps", str(capacity_mbps),
        "--congestion-threshold", str(congestion_threshold),
        "--seed", str(seed),
    ]
    if burst_duration is not None:
        cmd.extend(["--burst-duration", str(burst_duration)])

    print("\n---------------------------------------------------------------------------")
    print("Running Cell: %s (Strategy: %s, Traffic: %s, Duration: %ds)" % (
        run_id, strategy, pattern, duration
    ))
    print("---------------------------------------------------------------------------")

    try:
        res = subprocess.run(cmd, timeout=duration + 60)
        return res.returncode == 0
    except subprocess.TimeoutExpired:
        print("Error: Experiment cell timed out!")
        clean_mininet()
        return False
    except Exception as exc:
        print("Error executing experiment: %s" % exc)
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description="Adaptive SDN Monitoring Matrix Runner")
    parser.add_argument("--smoke", action="store_true", help="Run 1-cell smoke verification (burst + adaptive, 60s)")
    parser.add_argument("--full", action="store_true", help="Run full 15-cell matrix (includes fixed_0.5 and fixed_2)")
    parser.add_argument("--force", action="store_true", help="Force re-run even if cell manifest.json already exists")
    parser.add_argument("--repeats", type=int, default=1, help="Number of repetitions per cell (default: 1, use 3 for repeats)")
    parser.add_argument("--duration", type=int, default=30, help="Per-experiment duration in seconds (default: 30)")
    parser.add_argument("--capacity-mbps", type=float, default=10.0, help="Bottleneck link capacity in Mbps (default: 10.0)")
    parser.add_argument("--burst-duration", type=int, default=None, help="Override burst duration in seconds")
    parser.add_argument("--sweep", action="store_true", help="Include parameter sweeps (5/20 Mbps capacity and 4s/12s burst duration)")
    parser.add_argument("--all-patterns", action="store_true", help="Run all 4 traffic patterns (3 core + random_mix)")
    parser.add_argument("--patterns", default=None, help="Comma-separated list of patterns or 'core'/'extended'/'all'")
    parser.add_argument("--strategies", default=None, help="Comma-separated strategies (e.g. 'adaptive' or 'fixed_1,threshold,adaptive')")
    parser.add_argument("--congestion-threshold", type=float, default=CONGESTION_THRESHOLD, help="Congestion fraction (e.g. 0.60 for 6 Mbps, 0.80 for 8 Mbps)")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for random_mix traffic schedule (default: 42)")
    args = parser.parse_args()

    repeats = 1 if args.repeats is None else max(1, int(args.repeats))

    if args.patterns:
        raw_p = args.patterns.strip().lower()
        if raw_p == "all":
            selected_patterns = list(ALL_PATTERNS)
        elif raw_p == "core":
            selected_patterns = list(CORE_PATTERNS)
        elif raw_p == "extended":
            selected_patterns = list(EXTENDED_PATTERNS)
        else:
            selected_patterns = [p.strip() for p in args.patterns.split(",") if p.strip()]
            invalid = [p for p in selected_patterns if p not in ALL_PATTERNS]
            if invalid:
                parser.error("Unknown patterns: %s. Valid: %s" % (", ".join(invalid), ", ".join(ALL_PATTERNS)))
    elif args.all_patterns:
        selected_patterns = list(ALL_PATTERNS)
    else:
        selected_patterns = list(TRAFFIC_PATTERNS)

    if os.geteuid() != 0:
        print("Error: run_matrix.py must be run with sudo privileges (required by Mininet).")
        print("Usage: sudo %s %s" % (PYTHON_EXE, " ".join(sys.argv)))
        sys.exit(1)

    if args.strategies:
        strats = [s.strip() for s in args.strategies.split(",") if s.strip()]
        invalid_s = [s for s in strats if s not in FULL_STRATEGIES]
        if invalid_s:
            parser.error("Unknown strategies: %s. Valid: %s" % (", ".join(invalid_s), ", ".join(FULL_STRATEGIES)))
    else:
        strats = FULL_STRATEGIES if args.full else CORE_STRATEGIES
    cells = []
    if args.smoke:
        cells = [("smoke_burst_adaptive", "adaptive", "burst", args.capacity_mbps, args.burst_duration)]
    else:
        cap_tag = "" if abs(args.capacity_mbps - 10.0) < 1e-6 else ("_cap%g" % args.capacity_mbps)
        bd_tag = "" if args.burst_duration is None else ("_bd%d" % args.burst_duration)
        for rep in range(1, repeats + 1):
            rep_tag = "" if repeats == 1 else f"_rep{rep}"
            for pat in selected_patterns:
                for strat in strats:
                    run_id = f"{pat}_{strat}{cap_tag}{bd_tag}{rep_tag}"
                    cells.append((run_id, strat, pat, args.capacity_mbps, args.burst_duration))
        if args.sweep:
            for sweep_cap in (5.0, 20.0):
                for strat in CORE_STRATEGIES:
                    cells.append((f"burst_{strat}_cap{int(sweep_cap)}", strat, "burst", sweep_cap, None))
            for sweep_bd in (4, 12):
                for strat in CORE_STRATEGIES:
                    cells.append((f"burst_{strat}_bd{sweep_bd}", strat, "burst", 10.0, sweep_bd))

    total = len(cells)
    print("\n" + "#" * 75)
    print("# ADAPTIVE SDN MONITORING EXPERIMENTAL MATRIX")
    print("# Total Test Cells: %d | Duration per cell: %ds" % (total, args.duration))
    print("#" * 75)

    start_time = time.time()
    mininet_py = _find_python_with_module("mininet.net")
    plot_py = _find_python_with_module("matplotlib")
    completed = 0
    failed = 0

    for idx, (run_id, strategy, pattern, cell_cap, cell_bd) in enumerate(cells, 1):
        manifest_file = os.path.join(ROOT, "results", run_id, "manifest.json")
        rep1_manifest = os.path.join(ROOT, "results", f"{run_id}_rep1", "manifest.json")
        is_cached = os.path.isfile(manifest_file) and os.path.getsize(manifest_file) > 50
        if not is_cached and repeats == 1:
            is_cached = os.path.isfile(rep1_manifest) and os.path.getsize(rep1_manifest) > 50
        if not args.force and is_cached:
            print("\n---------------------------------------------------------------------------")
            print("[CACHED] [%d/%d] %s already completed successfully. Skipping." % (idx, total, run_id))
            print("---------------------------------------------------------------------------")
            completed += 1
            continue

        print("\n[%d/%d] Starting experiment cell..." % (idx, total))
        success = run_experiment_cell(
            run_id,
            strategy,
            pattern,
            args.duration,
            cell_cap,
            cell_bd,
            congestion_threshold=args.congestion_threshold,
            seed=args.seed,
            mininet_python=mininet_py,
        )
        if success:
            completed += 1
            print("[PASS] [%d/%d] Completed: %s" % (idx, total, run_id))
        else:
            failed += 1
            print("[FAIL] [%d/%d] Failed: %s" % (idx, total, run_id))

    total_time = time.time() - start_time
    print("\n" + "#" * 75)
    print("# MATRIX RUN COMPLETE in %.1f minutes" % (total_time / 60.0))
    print("# Completed: %d/%d | Failed: %d" % (completed, total, failed))
    print("#" * 75)

    # Automatically trigger plot generation if matplotlib is available
    print("\nGenerating academic comparison figures and summary markdown...")
    plot_script = os.path.join(ROOT, "plot_results.py")
    try:
        res = subprocess.run([plot_py, plot_script])
        if res.returncode != 0:
            print("\nTo generate plots directly on Ubuntu, install dependencies:")
            print("sudo apt install -y python3-matplotlib python3-pandas")
            print("python3 %s" % plot_script)
            print("Or copy 'results/' to Windows via scp where matplotlib is already installed.")
    except Exception as exc:
        print("Note: Plot script execution skipped: %s" % exc)


if __name__ == "__main__":
    main()

