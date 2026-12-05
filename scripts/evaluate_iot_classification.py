#!/usr/bin/env python3
"""Compute per-strategy LightGBM classification metrics from flow_predictions.csv.

Deduplicates repeated polling observations of the same 5-tuple within each run
using the maximum prediction probability and applies the 0.500 threshold.
Reports guard-skipped flow counts separately without treating skipped flows
as ML predictions. Python 3.9 compatible.
"""

import argparse
import csv
import glob
import json
import logging
import math
import os
from typing import Any, Dict, List, Optional, Tuple

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEFAULT_RESULTS_DIR = os.path.join(ROOT, "artifacts", "iot_adaptive_v2")
DEFAULT_META_PATH = os.path.join(ROOT, "artifacts", "models", "best_model_mininet_meta.json")
STRATEGY_ORDER = ("fixed_5", "fixed_2", "fixed_1", "threshold", "adaptive")
ATTACKER_IPS = {"syn": "10.0.0.11", "udp": "10.0.0.12", "icmp": "10.0.0.13", "benign": None}

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [IoTClassificationEval] %(message)s",
)
logger = logging.getLogger("IoTClassificationEval")


def load_default_threshold(meta_path: str = DEFAULT_META_PATH) -> float:
    """Load threshold from champion model metadata, defaulting to 0.500."""
    if os.path.isfile(meta_path):
        try:
            with open(meta_path, "r", encoding="utf-8") as fh:
                return float((json.load(fh) or {}).get("threshold", 0.5))
        except (OSError, ValueError):
            pass
    return 0.5


def _safe_div(num: float, den: float) -> float:
    return (num / den) if den > 0 else 0.0


def _wilson_ci95(successes: int, trials: int, z: float = 1.96) -> Tuple[float, float]:
    """Compute 95% Wilson score interval for a binomial proportion (e.g., FPR)."""
    if trials <= 0:
        return 0.0, 0.0
    p = successes / float(trials)
    denom = 1.0 + (z * z) / trials
    center = (p + (z * z) / (2.0 * trials)) / denom
    half = z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * trials)) / trials) / denom
    return round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)


def _confusion_metrics(tp: int, fp: int, tn: int, fn: int) -> Dict[str, Any]:
    total = tp + fp + tn + fn
    acc = _safe_div(tp + tn, total)
    prec = _safe_div(tp, tp + fp)
    rec = _safe_div(tp, tp + fn)
    f1 = _safe_div(2.0 * prec * rec, prec + rec)
    fpr = _safe_div(fp, fp + tn)
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1_score": round(f1, 4),
        "fpr": round(fpr, 4),
    }


def evaluate_results_dir(
    results_dir: str = DEFAULT_RESULTS_DIR,
    threshold: Optional[float] = None,
) -> Dict[str, Any]:
    """Aggregate deduplicated 5-tuple and per-observation ML metrics plus guard skips."""
    thresh = load_default_threshold() if threshold is None else float(threshold)
    pred_paths = sorted(glob.glob(os.path.join(results_dir, "*", "flow_predictions.csv")))
    if not pred_paths:
        raise FileNotFoundError(f"No flow_predictions.csv files found under {results_dir}")

    # strategy -> (run_id, scenario, src_ip, dst_ip, protocol, src_port, dst_port) -> {"gt": int, "max_prob": float}
    per_strategy_flows: Dict[str, Dict[Tuple[str, str, str, str, str, str, str], Dict[str, Any]]] = {}
    obs_counts: Dict[str, Dict[str, int]] = {}
    raw_counts: Dict[str, int] = {}
    skipped_totals: Dict[str, Dict[str, int]] = {}
    per_scenario_skips: Dict[str, Dict[str, Dict[str, int]]] = {}
    run_ids_by_strategy: Dict[str, List[str]] = {}
    obs_summary_mismatches: List[str] = []

    for csv_path in pred_paths:
        run_dir = os.path.dirname(csv_path)
        run_id = os.path.basename(run_dir)
        run_strategy: Optional[str] = None
        run_scenario: str = run_id.split("_", 1)[0] if "_" in run_id else "unknown"
        run_obs = 0

        with open(csv_path, "r", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                run_obs += 1
                strat = str(row.get("strategy", "")).strip() or "unknown"
                scen = str(row.get("attack_scenario", "")).strip() or run_scenario
                run_strategy = strat
                run_scenario = scen
                raw_counts[strat] = raw_counts.get(strat, 0) + 1
                obs = obs_counts.setdefault(
                    strat,
                    {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "fp_post_window_attacker": 0, "fp_true_benign_host": 0},
                )
                src_ip = str(row.get("src_ip", "")).strip()
                dst_ip = str(row.get("dst_ip", "")).strip()
                proto = str(row.get("protocol", "")).strip().upper()
                src_port = str(row.get("src_port", "0")).strip()
                dst_port = str(row.get("dst_port", "0")).strip()
                gt = int(float(row.get("ground_truth", 0) or 0))
                prob = float(row.get("prediction_probability", 0.0) or 0.0)
                pred_obs = 1 if prob >= thresh else 0

                if gt == 1 and pred_obs == 1:
                    obs["tp"] += 1
                elif gt == 0 and pred_obs == 1:
                    obs["fp"] += 1
                    att_ip = ATTACKER_IPS.get(scen.lower())
                    if att_ip and src_ip == att_ip:
                        obs["fp_post_window_attacker"] += 1
                    else:
                        obs["fp_true_benign_host"] += 1
                elif gt == 0 and pred_obs == 0:
                    obs["tn"] += 1
                else:
                    obs["fn"] += 1

                bucket = per_strategy_flows.setdefault(strat, {})
                key = (run_id, scen, src_ip, dst_ip, proto, src_port, dst_port)
                if key not in bucket:
                    bucket[key] = {"gt": gt, "max_prob": prob}
                else:
                    if gt > bucket[key]["gt"]:
                        bucket[key]["gt"] = gt
                    if prob > bucket[key]["max_prob"]:
                        bucket[key]["max_prob"] = prob

        # Load guard skip counts separately from controller_summary.json (or manifest.json)
        summary_data: Dict[str, Any] = {}
        for meta_name in ("controller_summary.json", "manifest.json"):
            mpath = os.path.join(run_dir, meta_name)
            if os.path.isfile(mpath):
                try:
                    with open(mpath, "r", encoding="utf-8") as mfh:
                        summary_data = json.load(mfh) or {}
                    break
                except (OSError, ValueError):
                    pass

        if "predictions_logged" in summary_data and int(summary_data["predictions_logged"]) != run_obs:
            obs_summary_mismatches.append(f"{run_id}: csv={run_obs} summary={summary_data['predictions_logged']}")

        strat_key = str(summary_data.get("strategy") or run_strategy or "unknown")
        run_ids_by_strategy.setdefault(strat_key, []).append(run_id)
        per_strategy_flows.setdefault(strat_key, {})
        raw_counts.setdefault(strat_key, 0)
        obs_counts.setdefault(
            strat_key,
            {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "fp_post_window_attacker": 0, "fp_true_benign_host": 0},
        )
        sk = skipped_totals.setdefault(
            strat_key,
            {"non_ip": 0, "protected_ip": 0, "already_blocked": 0, "volumetric_guard": 0},
        )
        scen_sk = per_scenario_skips.setdefault(strat_key, {}).setdefault(
            run_scenario,
            {"non_ip": 0, "protected_ip": 0, "already_blocked": 0, "volumetric_guard": 0},
        )
        run_skips = summary_data.get("skipped_counts") or {}
        for k in sk:
            val = int(run_skips.get(k, 0) or 0)
            sk[k] += val
            scen_sk[k] += val

    ordered_strats = [s for s in STRATEGY_ORDER if s in per_strategy_flows]
    for s in sorted(per_strategy_flows):
        if s not in ordered_strats:
            ordered_strats.append(s)

    metrics_by_strategy: List[Dict[str, Any]] = []
    for strat in ordered_strats:
        flows = per_strategy_flows[strat]
        tp = fp = tn = fn = 0
        for item in flows.values():
            gt = item["gt"]
            pred = 1 if item["max_prob"] >= thresh else 0
            if gt == 1 and pred == 1:
                tp += 1
            elif gt == 0 and pred == 1:
                fp += 1
            elif gt == 0 and pred == 0:
                tn += 1
            else:
                fn += 1

        uniq_m = _confusion_metrics(tp, fp, tn, fn)
        unique_total = tp + fp + tn + fn
        benign_total = fp + tn
        fpr_ci = _wilson_ci95(fp, benign_total)

        obs_d = obs_counts.get(strat, {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "fp_post_window_attacker": 0, "fp_true_benign_host": 0})
        obs_m = _confusion_metrics(obs_d["tp"], obs_d["fp"], obs_d["tn"], obs_d["fn"])
        obs_m["obs_total"] = obs_d["tp"] + obs_d["fp"] + obs_d["tn"] + obs_d["fn"]
        obs_m["fp_post_window_attacker"] = obs_d["fp_post_window_attacker"]
        obs_m["fp_true_benign_host"] = obs_d["fp_true_benign_host"]

        sk = skipped_totals.get(strat, {"non_ip": 0, "protected_ip": 0, "already_blocked": 0, "volumetric_guard": 0})
        total_skipped = sum(sk.values())

        metrics_by_strategy.append({
            "strategy": strat,
            "runs": len(run_ids_by_strategy.get(strat, [])),
            "unique_flows_evaluated": unique_total,
            "benign_unique_flows": benign_total,
            "raw_predictions": raw_counts.get(strat, 0),
            **uniq_m,
            "fpr_ci95": list(fpr_ci),
            "per_observation": obs_m,
            "skipped_counts": sk,
            "per_scenario_skips": per_scenario_skips.get(strat, {}),
            "total_skipped": total_skipped,
        })

    return {
        "results_dir": os.path.relpath(results_dir, ROOT),
        "threshold": thresh,
        "obs_matches_controller_summary": len(obs_summary_mismatches) == 0,
        "obs_summary_mismatches": obs_summary_mismatches,
        "strategies": metrics_by_strategy,
    }


def format_markdown_report(result: Dict[str, Any]) -> str:
    """Format unique-flow, per-observation, and guard-skip tables as Markdown."""
    lines = [
        "# Track 3 Per-Strategy LightGBM Classification Metrics",
        "",
        f"- **Results Directory:** `{result['results_dir']}`",
        f"- **Threshold:** `{result['threshold']:.3f}`",
        "- **Unique-Flow Unit:** `(run_id, attack_scenario, src_ip, dst_ip, protocol, src_port, dst_port)` using `max(prediction_probability)` across polling windows.",
        f"- **Raw Obs Verified vs `controller_summary.json`:** `{result['obs_matches_controller_summary']}`",
        "",
        "## 1. Unique-Flow Metrics (Max-Confidence per `(run_id, scenario, 5-tuple)`)",
        "",
        "| Strategy | Runs | Unique Flows | Benign Flows | TP | FP | TN | FN | Accuracy | Precision | Recall | F1-score | FPR | FPR 95% CI |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
    ]
    for row in result["strategies"]:
        ci_lo, ci_hi = row.get("fpr_ci95", [0.0, 0.0])
        lines.append(
            f"| `{row['strategy']}` | {row['runs']} | {row['unique_flows_evaluated']:,} | {row['benign_unique_flows']:,} "
            f"| {row['tp']:,} | {row['fp']:,} | {row['tn']:,} | {row['fn']:,} "
            f"| {row['accuracy']:.4f} | {row['precision']:.4f} | {row['recall']:.4f} | {row['f1_score']:.4f} | {row['fpr']:.4f} "
            f"| [{ci_lo:.4f}, {ci_hi:.4f}] |"
        )

    lines.extend([
        "",
        "## 2. Per-Observation Metrics (Raw LightGBM Evaluations across Polls)",
        "",
        "| Strategy | Raw Eval Obs | TP | FP (Total) | FP (Post-35s Attacker) | FP (True Benign) | TN | FN | Accuracy | Precision | Recall | F1-score | FPR |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for row in result["strategies"]:
        obs = row["per_observation"]
        lines.append(
            f"| `{row['strategy']}` | {obs['obs_total']:,} | {obs['tp']:,} | {obs['fp']:,} "
            f"| {obs['fp_post_window_attacker']:,} | {obs['fp_true_benign_host']:,} | {obs['tn']:,} | {obs['fn']:,} "
            f"| {obs['accuracy']:.4f} | {obs['precision']:.4f} | {obs['recall']:.4f} | {obs['f1_score']:.4f} | {obs['fpr']:.4f} |"
        )

    lines.extend([
        "",
        "## 3. Flows Skipped by Pre-ML Detection Guards (Excluded from LightGBM Metrics)",
        "",
        "| Strategy | Non-IP | Protected IP | Already Blocked | Volumetric Guard | Total Skipped |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
    ])
    for row in result["strategies"]:
        sk = row["skipped_counts"]
        lines.append(
            f"| `{row['strategy']}` | {sk['non_ip']:,} | {sk['protected_ip']:,} | {sk['already_blocked']:,} | {sk['volumetric_guard']:,} | {row['total_skipped']:,} |"
        )

    lines.extend([
        "",
        "### Skip Breakdown by Scenario (`benign`, `icmp`, `syn`, `udp`)",
        "",
        "| Strategy | Scenario | Non-IP | Protected IP | Already Blocked | Volumetric Guard |",
        "| :--- | :--- | ---: | ---: | ---: | ---: |",
    ])
    for row in result["strategies"]:
        scen_map = row.get("per_scenario_skips", {})
        for scen in sorted(scen_map):
            sk = scen_map[scen]
            lines.append(
                f"| `{row['strategy']}` | `{scen}` | {sk['non_ip']:,} | {sk['protected_ip']:,} | {sk['already_blocked']:,} | {sk['volumetric_guard']:,} |"
            )

    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate per-strategy Track 3 LightGBM classification metrics")
    parser.add_argument("--results-dir", default=DEFAULT_RESULTS_DIR, help="Directory containing <run_id>/flow_predictions.csv")
    parser.add_argument("--threshold", type=float, default=None, help="Override classification threshold (default: model meta 0.500)")
    args = parser.parse_args()

    results_dir = args.results_dir if os.path.isabs(args.results_dir) else os.path.abspath(os.path.join(ROOT, args.results_dir))
    result = evaluate_results_dir(results_dir=results_dir, threshold=args.threshold)
    md = format_markdown_report(result)

    md_path = os.path.join(results_dir, "iot_classification_metrics.md")
    json_path = os.path.join(results_dir, "iot_classification_metrics.json")
    with open(md_path, "w", encoding="utf-8") as mfh:
        mfh.write(md)
    with open(json_path, "w", encoding="utf-8") as jfh:
        json.dump(result, jfh, indent=2)

    logger.info("Saved classification report to %s and %s", md_path, json_path)
    logger.info("\n%s", md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
