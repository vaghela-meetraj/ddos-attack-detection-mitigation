#!/usr/bin/env python3
"""Package final evaluation metrics, summaries, plots, and raw proofs into Evaluations/.

Reads repository paths from configs/config.yaml and mirrors deliverables across
all three project tracks into a clean, submission-ready `Evaluations/` directory
without disturbing existing `artifacts/` or `adaptive_monitoring/` paths.
Python 3.9 compatible.
"""

import argparse
import logging
import os
import shutil
from typing import Any, Dict, List, Optional, Tuple

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEFAULT_CONFIG = os.path.join(ROOT, "configs", "config.yaml")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [PackageEvaluations] %(message)s",
)
logger = logging.getLogger("PackageEvaluations")


def _fallback_parse_config(path: str) -> Dict[str, Any]:
    """Minimal pure-stdlib parser for simple nested keys in configs/config.yaml."""
    parsed: Dict[str, Any] = {}
    section: Optional[str] = None
    with open(path, "r", encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.split("#", 1)[0].rstrip()
            if not line.strip():
                continue
            indent = len(line) - len(line.lstrip(" "))
            stripped = line.strip()
            if ":" not in stripped:
                continue
            key, val = stripped.split(":", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if indent == 0:
                if val == "":
                    parsed[key] = {}
                    section = key
                else:
                    parsed[key] = val
                    section = None
            elif section is not None and indent == 2 and isinstance(parsed.get(section), dict):
                if val != "":
                    parsed[section][key] = val
    return parsed


def load_config(config_path: str = DEFAULT_CONFIG) -> Dict[str, Any]:
    """Load configs/config.yaml using PyYAML when available or stdlib fallback."""
    if not os.path.isfile(config_path):
        return {}
    try:
        import yaml  # type: ignore

        with open(config_path, "r", encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}
    except ImportError:
        return _fallback_parse_config(config_path)


def _resolve_repo_path(rel_or_abs: str) -> str:
    if os.path.isabs(rel_or_abs):
        return rel_or_abs
    return os.path.abspath(os.path.join(ROOT, rel_or_abs))


def _copy_matching_files(
    src_dir: str,
    dst_dir: str,
    suffixes: Tuple[str, ...],
) -> List[str]:
    """Copy top-level files from src_dir matching suffixes into dst_dir."""
    copied: List[str] = []
    if not os.path.isdir(src_dir):
        return copied
    os.makedirs(dst_dir, exist_ok=True)
    for name in sorted(os.listdir(src_dir)):
        src = os.path.join(src_dir, name)
        if os.path.isfile(src) and name.endswith(suffixes):
            shutil.copy2(src, os.path.join(dst_dir, name))
            copied.append(name)
    return copied


def _copy_run_proofs(
    runs_root: str,
    dst_raw_dir: str,
    allowed_suffixes: Tuple[str, ...] = (".json", ".csv", ".log"),
    skip_prefixes: Tuple[str, ...] = ("smoke_", "test_", "gate_"),
) -> int:
    """Copy per-run raw proof subdirectories (CSVs, manifests, logs) cleanly."""
    if not os.path.isdir(runs_root):
        return 0
    count = 0
    for entry in sorted(os.listdir(runs_root)):
        src_run = os.path.join(runs_root, entry)
        if not os.path.isdir(src_run) or entry in ("plots", "plots2"):
            continue
        if entry.startswith(skip_prefixes):
            continue
        dst_run = os.path.join(dst_raw_dir, entry)
        files = _copy_matching_files(src_run, dst_run, allowed_suffixes)
        if files:
            count += 1
    return count


def package_evaluations(
    config_path: str = DEFAULT_CONFIG,
    output_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Build consolidated Evaluations/ tree from all three experiment tracks."""
    cfg = load_config(config_path)
    paths_cfg = cfg.get("paths", {}) or {}
    adm_cfg = cfg.get("adaptive_monitoring", {}) or {}

    mininet_dir = _resolve_repo_path(str(paths_cfg.get("artifacts_dir", "artifacts/mininet")))
    iot_adaptive_dir = _resolve_repo_path(str(adm_cfg.get("results_dir", "artifacts/iot_adaptive")))
    track2_dir = _resolve_repo_path("adaptive_monitoring")

    eval_root = _resolve_repo_path(output_dir or "Evaluations")
    if os.path.isdir(eval_root):
        shutil.rmtree(eval_root)
    os.makedirs(eval_root, exist_ok=True)

    # 1. Track 1: Mininet ML DDoS Detection
    t1_dir = os.path.join(eval_root, "01_ML_DDoS_Detection")
    t1_files = _copy_matching_files(mininet_dir, t1_dir, (".md", ".json", ".png"))

    # 2. Track 2: Adaptive Congestion Monitoring (B.Tech Proposal Baseline)
    t2_dir = os.path.join(eval_root, "02_Adaptive_Congestion_Monitoring")
    t2_plots_src = os.path.join(track2_dir, "plots2")
    if not os.path.isdir(t2_plots_src) or not os.listdir(t2_plots_src):
        t2_plots_src = os.path.join(track2_dir, "plots")
    t2_files = _copy_matching_files(t2_plots_src, os.path.join(t2_dir, "plots"), (".png",))
    t2_summary = _copy_matching_files(t2_plots_src, t2_dir, (".md",))
    t2_runs = _copy_run_proofs(
        os.path.join(track2_dir, "results"),
        os.path.join(t2_dir, "raw_runs"),
    )

    # 3. Track 3: IoT Adaptive Monitoring + ML DDoS Mitigation
    t3_dir = os.path.join(eval_root, "03_IoT_Adaptive_Defense")
    t3_summary = _copy_matching_files(iot_adaptive_dir, t3_dir, (".md", ".json"))
    t3_plots = _copy_matching_files(os.path.join(iot_adaptive_dir, "plots"), os.path.join(t3_dir, "plots"), (".png",))
    t3_runs = _copy_run_proofs(
        iot_adaptive_dir,
        os.path.join(t3_dir, "raw_runs"),
    )

    readme_lines = [
        "# Evaluations: Consolidated Results & Proof Package",
        "",
        "This folder consolidates the final reports, plots, and per-run experimental proof across all three tracks:",
        "",
        "## Folder Structure",
        "",
        "1. `01_ML_DDoS_Detection/`",
        f"   - Source: `{os.path.relpath(mininet_dir, ROOT)}`",
        f"   - Copied artifacts ({len(t1_files)} files): `{', '.join(t1_files) if t1_files else 'None'}`",
        "2. `02_Adaptive_Congestion_Monitoring/`",
        f"   - Source: `{os.path.relpath(t2_plots_src, ROOT)}` and `adaptive_monitoring/results/`",
        f"   - Summary reports: `{', '.join(t2_summary) if t2_summary else 'None'}`",
        f"   - Plots ({len(t2_files)}): `{', '.join(t2_files) if t2_files else 'None'}`",
        f"   - Raw proof run folders: `{t2_runs}`",
        "3. `03_IoT_Adaptive_Defense/`",
        f"   - Source: `{os.path.relpath(iot_adaptive_dir, ROOT)}`",
        f"   - Summary reports: `{', '.join(t3_summary) if t3_summary else 'None'}`",
        f"   - Plots ({len(t3_plots)}): `{', '.join(t3_plots) if t3_plots else 'None'}`",
        f"   - Raw proof run folders: `{t3_runs}`",
        "",
        "Re-run `python3 scripts/package_evaluations.py` any time after refreshing VM results to update this bundle.",
        "",
    ]
    readme_path = os.path.join(eval_root, "README.md")
    with open(readme_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(readme_lines))

    summary = {
        "eval_root": eval_root,
        "track1_files": len(t1_files),
        "track2_plots": len(t2_files),
        "track2_raw_runs": t2_runs,
        "track3_plots": len(t3_plots),
        "track3_raw_runs": t3_runs,
    }
    logger.info(
        "Packaged Evaluations into %s (Track1=%d files, Track2=%d plots/%d runs, Track3=%d plots/%d runs)",
        eval_root,
        summary["track1_files"],
        summary["track2_plots"],
        summary["track2_raw_runs"],
        summary["track3_plots"],
        summary["track3_raw_runs"],
    )
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Package final results and raw proofs into Evaluations/")
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="Path to configs/config.yaml")
    parser.add_argument("--output-dir", default=None, help="Target Evaluations directory (default: <repo>/Evaluations)")
    args = parser.parse_args()
    package_evaluations(config_path=args.config, output_dir=args.output_dir)


if __name__ == "__main__":
    main()
