#!/usr/bin/env python3
"""
Preprocess real Mininet SDN runs into scenario-separated train/val/test splits.
Derives 0/1 ground truth labels from run manifests (attack window and host IPs).
"""

import json
import logging
import os
import sys
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd
import yaml

# Ensure project root is in sys.path
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.phase15_common import label_frame, load_features, load_manifest
from scripts.preprocess_kaggle import preprocess_frame

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s"
)
logger = logging.getLogger("PreprocessMininet")


def load_config(config_path: str = "configs/config.yaml") -> Dict[str, Any]:
    """Load configuration YAML file."""
    with open(os.path.join(ROOT, config_path), "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def build_mininet_splits(config: Optional[Dict[str, Any]] = None) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Process raw Mininet CSVs and split into train, val, and unseen test sets."""
    if config is None:
        config = load_config()

    raw_dir = os.path.join(ROOT, config["paths"]["raw_mininet_dir"])
    out_dir = os.path.join(ROOT, config["paths"]["processed_mininet_dir"])
    os.makedirs(out_dir, exist_ok=True)

    features = load_features(ROOT)
    train_runs = set(config["split"]["train_runs"])
    val_runs = set(config["split"]["val_runs"])
    test_runs = set(config["split"]["test_unseen_runs"])

    protocol_categories = ["ICMP", "TCP", "UDP"]

    train_frames: List[pd.DataFrame] = []
    val_frames: List[pd.DataFrame] = []
    test_frames: List[pd.DataFrame] = []

    stats_summary: List[Dict[str, Any]] = []

    all_manifests = sorted([
        f for f in os.listdir(raw_dir)
        if f.startswith("manifest_") and f.endswith(".json")
    ])

    logger.info("Found %d manifests in %s", len(all_manifests), raw_dir)

    for m_file in all_manifests:
        run_id = m_file[len("manifest_"):-5]
        manifest = load_manifest(run_id, raw_dir)
        csv_file = os.path.join(raw_dir, f"{run_id}.csv")

        if not os.path.isfile(csv_file):
            logger.warning("CSV file missing for %s; skipping", run_id)
            continue

        raw = pd.read_csv(csv_file)
        y = label_frame(raw, manifest)

        prepared = preprocess_frame(raw, protocol_categories=protocol_categories)
        prepared["label"] = y
        prepared["run_id"] = run_id
        prepared["attack_type"] = manifest.get("attack_type", "unknown")

        # Keep relevant feature columns + metadata
        keep_cols = features + ["label", "run_id", "attack_type"]
        subset = prepared[keep_cols].copy()

        total_rows = len(subset)
        attack_rows = int(y.sum())
        benign_rows = total_rows - attack_rows

        assigned_split = "unassigned"
        if run_id in train_runs:
            train_frames.append(subset)
            assigned_split = "train"
        elif run_id in val_runs:
            val_frames.append(subset)
            assigned_split = "val"
        elif run_id in test_runs:
            test_frames.append(subset)
            assigned_split = "test_unseen"
        else:
            logger.info("Run %s not listed in split config; adding to train by default", run_id)
            train_frames.append(subset)
            assigned_split = "train (fallback)"

        stats_summary.append({
            "run_id": run_id,
            "attack_type": manifest.get("attack_type", "unknown"),
            "split": assigned_split,
            "total_rows": total_rows,
            "benign_rows": benign_rows,
            "attack_rows": attack_rows,
            "attack_pct": round(attack_rows / max(1, total_rows) * 100, 2),
        })

    train_df = pd.concat(train_frames, ignore_index=True) if train_frames else pd.DataFrame()
    val_df = pd.concat(val_frames, ignore_index=True) if val_frames else pd.DataFrame()
    test_df = pd.concat(test_frames, ignore_index=True) if test_frames else pd.DataFrame()

    train_csv_path = os.path.join(out_dir, "train.csv")
    val_csv_path = os.path.join(out_dir, "val.csv")
    test_csv_path = os.path.join(out_dir, "test_unseen.csv")

    train_df.to_csv(train_csv_path, index=False)
    val_df.to_csv(val_csv_path, index=False)
    test_df.to_csv(test_csv_path, index=False)

    logger.info("Train rows: %d | Val rows: %d | Test Unseen rows: %d", len(train_df), len(val_df), len(test_df))

    # Write dataset report
    report_path = os.path.join(out_dir, "dataset_report.md")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("# Mininet Dataset Scenario Split Report\n\n")
        f.write(f"- Total rows: {len(train_df) + len(val_df) + len(test_df)}\n")
        f.write(f"- Train rows: {len(train_df)}\n")
        f.write(f"- Validation rows: {len(val_df)}\n")
        f.write(f"- Test Unseen rows: {len(test_df)}\n\n")
        f.write("| Run ID | Attack Type | Assigned Split | Total Rows | Benign | Attack | Attack % |\n")
        f.write("|:---|:---|:---:|---:|---:|---:|---:|\n")
        for s in stats_summary:
            f.write(f"| {s['run_id']} | {s['attack_type']} | {s['split']} | {s['total_rows']} | {s['benign_rows']} | {s['attack_rows']} | {s['attack_pct']}% |\n")

    logger.info("Report written to %s", report_path)
    return train_df, val_df, test_df


if __name__ == "__main__":
    build_mininet_splits()

