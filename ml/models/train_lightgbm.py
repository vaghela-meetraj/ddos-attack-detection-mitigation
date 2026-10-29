#!/usr/bin/env python3
"""
LightGBM training script for DDoS detection.
Supports both Kaggle benchmark and real Mininet SDN datasets.
Python 3.9 compatible.
"""

import argparse
import json
import logging
import os
import sys
import time
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
import pandas as pd
import yaml
from lightgbm import LGBMClassifier

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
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
    format="%(asctime)s [%(levelname)s] [TrainLightGBM] %(message)s"
)
logger = logging.getLogger("TrainLightGBM")


def load_config() -> Dict[str, Any]:
    with open(os.path.join(ROOT, "configs/config.yaml"), "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def main():
    parser = argparse.ArgumentParser(description="Train LightGBM for DDoS detection")
    parser.add_argument("--dataset", type=str, default="mininet", choices=["mininet", "kaggle", "synthetic"])
    args = parser.parse_args()

    config = load_config()
    seed = config.get("random_seed", 42)

    if args.dataset == "mininet":
        data_dir = os.path.join(ROOT, config["paths"]["processed_mininet_dir"])
        out_dir = os.path.join(ROOT, config["paths"]["artifacts_dir"])
        features = load_features(ROOT)
    elif args.dataset == "kaggle":
        data_dir = os.path.join(ROOT, "data/processed/kaggle")
        out_dir = os.path.join(ROOT, config["paths"]["artifacts_kaggle_dir"])
        features = load_features(ROOT)
    else:
        data_dir = os.path.join(ROOT, "data/processed")
        out_dir = os.path.join(ROOT, "ml/models/results")
        features = ["packet_count", "byte_count", "syn_ratio", "asym_flow_ratio", "src_ip_entropy"]

    os.makedirs(out_dir, exist_ok=True)

    train_path = os.path.join(data_dir, "train.csv")
    test_path = os.path.join(data_dir, "test_unseen.csv" if args.dataset == "mininet" else "test.csv")

    logger.info("Loading training data from %s", train_path)
    train_df = pd.read_csv(train_path)
    test_df = pd.read_csv(test_path)

    X_train = train_df[features].astype(float).values
    y_train = train_df["label"].astype(int).values
    X_test = test_df[features].astype(float).values
    y_test = test_df["label"].astype(int).values

    cfg = config.get("models", {}).get("lightgbm", {})
    model = LGBMClassifier(
        n_estimators=cfg.get("n_estimators", 100),
        learning_rate=cfg.get("learning_rate", 0.05),
        max_depth=cfg.get("max_depth", 8),
        num_leaves=cfg.get("num_leaves", 31),
        random_state=seed,
        verbose=-1,
    )

    t0 = time.perf_counter()
    model.fit(X_train, y_train)
    train_time = round(time.perf_counter() - t0, 3)
    logger.info("Training finished in %.3f seconds", train_time)

    latency_ms = measure_inference_latency(model, X_test[:100])
    logger.info("Inference latency: %.4f ms per sample", latency_ms)

    test_proba = model.predict_proba(X_test)[:, 1]
    test_pred = (test_proba >= 0.5).astype(int)
    metrics = compute_classification_metrics(y_test, test_pred, test_proba)
    metrics["train_time_sec"] = train_time
    metrics["latency_ms"] = latency_ms

    logger.info("Test Metrics: F1=%.4f, Precision=%.4f, Recall=%.4f, FPR=%.4f",
                metrics["f1"], metrics["precision"], metrics["recall"], metrics["fpr"])

    # Persist model
    model_path = os.path.join(out_dir, "lightgbm.joblib")
    joblib.dump(model, model_path)
    logger.info("Model saved to %s", model_path)

    # Save metrics JSON
    metrics_path = os.path.join(out_dir, "lightgbm_metrics.json")
    with open(metrics_path, "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)

    # Save plots
    cm_path = os.path.join(out_dir, "confusion_matrix_lightgbm.png")
    roc_path = os.path.join(out_dir, "roc_lightgbm.png")
    plot_confusion_matrix(y_test, test_pred, cm_path, title="LightGBM Confusion Matrix")
    plot_roc_curve(y_test, test_proba, roc_path, title="LightGBM ROC Curve")
    logger.info("Artifacts saved in %s", out_dir)


if __name__ == "__main__":
    main()
