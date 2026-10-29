"""
Common metrics, evaluation, and plotting utilities for ML models.
Python 3.9 compatible.
"""

import json
import logging
import os
import time
from typing import Any, Dict, List, Optional, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
    auc
)

logger = logging.getLogger("Metrics")


def compute_classification_metrics(y_true: np.ndarray, y_pred: np.ndarray, y_proba: Optional[np.ndarray] = None) -> Dict[str, Any]:
    """Compute comprehensive classification metrics including FPR, FNR, F1, and AUC."""
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()

    precision = float(precision_score(y_true, y_pred, zero_division=0))
    recall = float(recall_score(y_true, y_pred, zero_division=0))
    f1 = float(f1_score(y_true, y_pred, zero_division=0))
    accuracy = float(accuracy_score(y_true, y_pred))

    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0

    roc_auc = 0.0
    pr_auc = 0.0
    if y_proba is not None and len(np.unique(y_true)) > 1:
        try:
            roc_auc = float(roc_auc_score(y_true, y_proba))
            precisions, recalls, _ = precision_recall_curve(y_true, y_proba)
            pr_auc = float(auc(recalls, precisions))
        except Exception as e:
            logger.warning("Could not compute AUC: %s", e)

    return {
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr,
        "fnr": fnr,
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
    }


def measure_inference_latency(model: Any, X_sample: np.ndarray, n_iterations: int = 1000) -> float:
    """Measure average single-sample inference latency in milliseconds."""
    # Warmup
    if hasattr(model, "predict_proba"):
        for _ in range(50):
            _ = model.predict_proba(X_sample[:1])
    else:
        for _ in range(50):
            _ = model.predict(X_sample[:1])

    start_time = time.perf_counter()
    if hasattr(model, "predict_proba"):
        for _ in range(n_iterations):
            _ = model.predict_proba(X_sample[:1])
    else:
        for _ in range(n_iterations):
            _ = model.predict(X_sample[:1])
    end_time = time.perf_counter()

    latency_ms = ((end_time - start_time) / n_iterations) * 1000.0
    return round(latency_ms, 4)


def plot_confusion_matrix(y_true: np.ndarray, y_pred: np.ndarray, output_path: str, title: str = "Confusion Matrix") -> None:
    """Plot and save confusion matrix as PNG."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])

    fig, ax = plt.subplots(figsize=(5, 4))
    im = ax.imshow(cm, cmap="Blues")
    ax.set_title(title)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("True Ground Truth")
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(["Benign (0)", "Attack (1)"])
    ax.set_yticklabels(["Benign (0)", "Attack (1)"])

    for (i, j), val in np.ndenumerate(cm):
        color = "white" if val > cm.max() / 2 else "black"
        ax.text(j, i, f"{val:,}", ha="center", va="center", color=color, fontweight="bold")

    fig.colorbar(im, ax=ax)
    fig.tight_layout()
    fig.savefig(output_path, dpi=150)
    plt.close(fig)


def plot_roc_curve(y_true: np.ndarray, y_proba: np.ndarray, output_path: str, title: str = "ROC Curve") -> None:
    """Plot and save ROC curve as PNG."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    if len(np.unique(y_true)) <= 1:
        return

    fpr_vals, tpr_vals, _ = roc_curve(y_true, y_proba)
    roc_score = auc(fpr_vals, tpr_vals)

    fig, ax = plt.subplots(figsize=(5, 4))
    ax.plot(fpr_vals, tpr_vals, color="darkorange", lw=2, label=f"ROC (AUC = {roc_score:.4f})")
    ax.plot([0, 1], [0, 1], color="navy", lw=1.5, linestyle="--")
    ax.set_xlim([0.0, 1.0])
    ax.set_ylim([0.0, 1.05])
    ax.set_xlabel("False Positive Rate")
    ax.set_ylabel("True Positive Rate")
    ax.set_title(title)
    ax.legend(loc="lower right")
    fig.tight_layout()
    fig.savefig(output_path, dpi=150)
    plt.close(fig)

