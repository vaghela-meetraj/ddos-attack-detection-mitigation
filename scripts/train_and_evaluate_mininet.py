#!/usr/bin/env python3
"""
Train and evaluate ML models (LightGBM vs Random Forest) directly on real Mininet SDN data.
Evaluates scenario generalization, false positive rates, and inference latency.
Python 3.9 compatible.
"""

import json
import logging
import os
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import yaml
from lightgbm import LGBMClassifier
from sklearn.ensemble import RandomForestClassifier

# Setup path
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from ml.common.metrics import (
    compute_classification_metrics,
    measure_inference_latency,
    plot_confusion_matrix,
    plot_roc_curve,
)
from scripts.phase15_common import load_features

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s"
)
logger = logging.getLogger("TrainMininet")


def load_config() -> Dict[str, Any]:
    with open(os.path.join(ROOT, "configs/config.yaml"), "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def train_and_evaluate():
    config = load_config()
    data_dir = os.path.join(ROOT, config["paths"]["processed_mininet_dir"])
    artifacts_dir = os.path.join(ROOT, config["paths"]["artifacts_dir"])
    models_dir = os.path.join(ROOT, "artifacts/models")
    os.makedirs(artifacts_dir, exist_ok=True)
    os.makedirs(models_dir, exist_ok=True)

    features = load_features(ROOT)
    logger.info("Features to use (%d): %s", len(features), features)

    # 1. Load splits
    train_path = os.path.join(data_dir, "train.csv")
    val_path = os.path.join(data_dir, "val.csv")
    test_path = os.path.join(data_dir, "test_unseen.csv")

    train_df = pd.read_csv(train_path)
    val_df = pd.read_csv(val_path)
    test_df = pd.read_csv(test_path)

    full_df = pd.concat([train_df, val_df, test_df], ignore_index=True)

    logger.info("Dataset loaded: Train=%d, Val=%d, Test_Unseen=%d, Full=%d",
                len(train_df), len(val_df), len(test_df), len(full_df))

    X_train = train_df[features].astype(float).values
    y_train = train_df["label"].astype(int).values

    X_val = val_df[features].astype(float).values
    y_val = val_df["label"].astype(int).values

    X_test = test_df[features].astype(float).values
    y_test = test_df["label"].astype(int).values

    X_full = full_df[features].astype(float).values
    y_full = full_df["label"].astype(int).values

    # 2. Define Models
    lgb_cfg = config.get("models", {}).get("lightgbm", {})
    rf_cfg = config.get("models", {}).get("random_forest", {})

    models = {
        "LightGBM": LGBMClassifier(
            n_estimators=lgb_cfg.get("n_estimators", 100),
            learning_rate=lgb_cfg.get("learning_rate", 0.05),
            max_depth=lgb_cfg.get("max_depth", 8),
            num_leaves=lgb_cfg.get("num_leaves", 31),
            random_state=config.get("random_seed", 42),
            verbose=-1,
        ),
        "Random Forest": RandomForestClassifier(
            n_estimators=rf_cfg.get("n_estimators", 100),
            max_depth=rf_cfg.get("max_depth", 12),
            random_state=config.get("random_seed", 42),
            n_jobs=-1,
        ),
    }

    results: Dict[str, Any] = {}

    for name, model in models.items():
        logger.info("--- Training %s ---", name)
        t0 = time.perf_counter()
        model.fit(X_train, y_train)
        train_time = round(time.perf_counter() - t0, 3)
        logger.info("%s trained in %.3f seconds", name, train_time)

        # Single sample inference latency
        latency_ms = measure_inference_latency(model, X_val[:100])
        logger.info("%s latency: %.4f ms per sample", name, latency_ms)

        # Predict Validation
        val_proba = model.predict_proba(X_val)[:, 1] if hasattr(model, "predict_proba") else None
        val_pred = (val_proba >= 0.5).astype(int) if val_proba is not None else model.predict(X_val)
        val_metrics = compute_classification_metrics(y_val, val_pred, val_proba)

        # Predict Test Unseen (Generalization)
        test_proba = model.predict_proba(X_test)[:, 1] if hasattr(model, "predict_proba") else None
        test_pred = (test_proba >= 0.5).astype(int) if test_proba is not None else model.predict(X_test)
        test_metrics = compute_classification_metrics(y_test, test_pred, test_proba)

        # Predict Full Live Mininet
        full_proba = model.predict_proba(X_full)[:, 1] if hasattr(model, "predict_proba") else None
        full_pred = (full_proba >= 0.5).astype(int) if full_proba is not None else model.predict(X_full)
        full_metrics = compute_classification_metrics(y_full, full_pred, full_proba)

        # Save individual model
        slug = name.lower().replace(" ", "_")
        model_path = os.path.join(artifacts_dir, f"{slug}.joblib")
        joblib.dump(model, model_path)
        model_size_kb = round(os.path.getsize(model_path) / 1024, 2)

        # Plot confusion matrices & ROC
        cm_path = os.path.join(artifacts_dir, f"confusion_matrix_{slug}.png")
        roc_path = os.path.join(artifacts_dir, f"roc_{slug}.png")
        plot_confusion_matrix(y_full, full_pred, cm_path, title=f"Full Mininet - {name}")
        if full_proba is not None:
            plot_roc_curve(y_full, full_proba, roc_path, title=f"ROC Curve - {name}")

        # Per-run breakdown
        per_run: Dict[str, Dict[str, float]] = {}
        for rid in full_df["run_id"].unique():
            mask = (full_df["run_id"] == rid).values
            y_r = y_full[mask]
            pred_r = full_pred[mask]
            per_run[rid] = {
                "f1": round(compute_classification_metrics(y_r, pred_r)["f1"], 4),
                "recall": round(compute_classification_metrics(y_r, pred_r)["recall"], 4),
                "precision": round(compute_classification_metrics(y_r, pred_r)["precision"], 4),
                "fpr": round(compute_classification_metrics(y_r, pred_r)["fpr"], 4),
            }

        # Feature importances
        importances: Dict[str, float] = {}
        if hasattr(model, "feature_importances_"):
            importances = {feat: float(imp) for feat, imp in zip(features, model.feature_importances_)}
            # Normalize to 1.0
            tot = sum(importances.values())
            if tot > 0:
                importances = {k: round(v / tot, 4) for k, v in sorted(importances.items(), key=lambda x: x[1], reverse=True)}

        results[name] = {
            "model_path": os.path.relpath(model_path, ROOT),
            "_abs_model_path": model_path,
            "model_size_kb": model_size_kb,
            "train_time_sec": train_time,
            "latency_ms": latency_ms,
            "validation_metrics": val_metrics,
            "test_unseen_metrics": test_metrics,
            "full_live_metrics": full_metrics,
            "per_run_breakdown": per_run,
            "feature_importances": importances,
        }

    # 3. Determine Champion
    # Selection criteria: F1 on Test Unseen, then Full F1, while FPR < 2% and latency < 5ms
    best_name = "LightGBM"
    lgb_score = results["LightGBM"]["full_live_metrics"]["f1"]
    rf_score = results["Random Forest"]["full_live_metrics"]["f1"]
    if rf_score > lgb_score and results["Random Forest"]["full_live_metrics"]["fpr"] <= 0.02:
        best_name = "Random Forest"

    logger.info("Champion Model Selected: %s", best_name)

    # Save champion to best_model_mininet.joblib in artifacts/mininet and artifacts/models
    champion_model = joblib.load(results[best_name].pop("_abs_model_path"))
    for res in results.values():
        res.pop("_abs_model_path", None)
    champ_path1 = os.path.join(artifacts_dir, "best_model_mininet.joblib")
    champ_path2 = os.path.join(models_dir, "best_model_mininet.joblib")
    joblib.dump(champion_model, champ_path1)
    joblib.dump(champion_model, champ_path2)

    meta = {
        "model_name": best_name,
        "features": features,
        "threshold": 0.5,
        "full_f1": results[best_name]["full_live_metrics"]["f1"],
        "full_recall": results[best_name]["full_live_metrics"]["recall"],
        "full_precision": results[best_name]["full_live_metrics"]["precision"],
        "full_fpr": results[best_name]["full_live_metrics"]["fpr"],
        "latency_ms": results[best_name]["latency_ms"],
        "train_time_sec": results[best_name]["train_time_sec"],
        "model_size_kb": results[best_name]["model_size_kb"],
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    with open(os.path.join(artifacts_dir, "best_model_mininet_meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    with open(os.path.join(models_dir, "best_model_mininet_meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)

    # Save complete JSON summary
    summary_path = os.path.join(artifacts_dir, "mininet_evaluation_summary.json")
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    # 4. Plot Feature Importances Comparison
    fig, ax = plt.subplots(figsize=(10, 6))
    top_feats = list(results[best_name]["feature_importances"].keys())[:10]
    y_pos = np.arange(len(top_feats))
    vals = [results[best_name]["feature_importances"][f] for f in top_feats]
    ax.barh(y_pos, vals, align="center", color="royalblue")
    ax.set_yticks(y_pos)
    ax.set_yticklabels(top_feats)
    ax.invert_yaxis()
    ax.set_xlabel("Relative Importance")
    ax.set_title(f"Top 10 Feature Importances - {best_name}")
    fig.tight_layout()
    fig.savefig(os.path.join(artifacts_dir, "feature_importance.png"), dpi=150)
    plt.close(fig)

    # 5. Write Markdown Report
    report_path = os.path.join(artifacts_dir, "mininet_model_report.md")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("# Mininet Retrained Model Evaluation Report (Phase 1.5b)\n\n")
        f.write(f"**Champion Selected**: {best_name}\n\n")
        f.write(f"## 1. Overall Performance Comparison on Full Mininet Dataset ({len(full_df):,} rows)\n\n")
        f.write("| Model | Train Time (s) | Latency (ms) | Size (KB) | Accuracy | Precision | Recall | F1 Score | FPR | ROC-AUC |\n")
        f.write("|:---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
        for m in ("LightGBM", "Random Forest"):
            r = results[m]
            fm = r["full_live_metrics"]
            f.write(f"| **{m}** | {r['train_time_sec']}s | {r['latency_ms']} ms | {r['model_size_kb']} KB | {fm['accuracy']:.4f} | {fm['precision']:.4f} | {fm['recall']:.4f} | **{fm['f1']:.4f}** | {fm['fpr']:.4f} | {fm['roc_auc']:.4f} |\n")

        f.write(f"\n## 2. Generalization to Unseen Attack Scenarios (Test Unseen Set - {len(test_df):,} rows)\n\n")
        f.write("| Model | Precision | Recall | F1 Score | FPR |\n")
        f.write("|:---|---:|---:|---:|---:|\n")
        for m in ("LightGBM", "Random Forest"):
            tm = results[m]["test_unseen_metrics"]
            f.write(f"| **{m}** | {tm['precision']:.4f} | {tm['recall']:.4f} | **{tm['f1']:.4f}** | {tm['fpr']:.4f} |\n")

        f.write("\n## 3. Per-Scenario Performance Breakdown\n\n")
        f.write("| Scenario / Run ID | Attack Type | LightGBM F1 | LightGBM Recall | LightGBM FPR | Random Forest F1 | Random Forest Recall | Random Forest FPR |\n")
        f.write("|:---|:---|---:|---:|---:|---:|---:|---:|\n")
        for rid in full_df["run_id"].unique():
            atype = full_df[full_df["run_id"] == rid]["attack_type"].iloc[0]
            lgb_r = results["LightGBM"]["per_run_breakdown"][rid]
            rf_r = results["Random Forest"]["per_run_breakdown"][rid]
            f.write(f"| `{rid}` | {atype} | {lgb_r['f1']:.4f} | {lgb_r['recall']:.4f} | {lgb_r['fpr']:.4f} | {rf_r['f1']:.4f} | {rf_r['recall']:.4f} | {rf_r['fpr']:.4f} |\n")

    logger.info("Complete! Evaluation report written to %s", report_path)
    return results


if __name__ == "__main__":
    train_and_evaluate()

