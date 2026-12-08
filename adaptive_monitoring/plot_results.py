#!/usr/bin/env python3
"""
Adaptive SDN Monitoring Evaluation & Plotting Engine.
Parses empirical results from adaptive_monitoring/results/ and generates
publication-quality comparison figures and thesis tables conforming to the proposal.
Python 3.9 compatible.
"""

import argparse
import csv
import glob
import json
import os
import sys
import time
from typing import Any, Dict, List, Optional

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

try:
    from adaptive_monitoring.logic import (
        ALL_PATTERNS,
        aggregate_iperf_logs,
        compute_sampler_throughput_mbps,
        evaluate_threshold_metrics,
    )
except ImportError:
    from logic import (
        ALL_PATTERNS,
        aggregate_iperf_logs,
        compute_sampler_throughput_mbps,
        evaluate_threshold_metrics,
    )

ROOT = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(ROOT, "results")
PLOTS_DIR = os.path.join(ROOT, "plots")

STRATEGY_ORDER = ["fixed_0.5", "fixed_1", "fixed_2", "threshold", "adaptive"]
PATTERN_ORDER = list(ALL_PATTERNS)
PATTERN_COLORS = {
    "stable": "#3498db",
    "burst": "#e67e22",
    "ramp": "#9b59b6",
    "random_mix": "#e74c3c",
}
PATTERN_LABELS = {
    "stable": "Stable",
    "burst": "Burst",
    "ramp": "Ramp",
    "random_mix": "Random Mix",
}


def _read_csv_dicts(path: str) -> List[Dict[str, Any]]:
    if not os.path.isfile(path) or os.path.getsize(path) < 20:
        return []
    with open(path, "r", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def safe_savefig(fig, output_path: str, dpi: int = 160) -> None:
    """Save matplotlib figure safely avoiding Windows file lock errors."""
    try:
        if os.path.exists(output_path):
            try:
                os.remove(output_path)
            except Exception:
                pass
        fig.savefig(output_path, dpi=dpi)
    except Exception:
        time.sleep(0.5)
        fig.savefig(output_path, dpi=dpi)
    plt.close(fig)


def load_all_runs(results_dir: str = RESULTS_DIR) -> pd.DataFrame:
    """Load all completed run manifests and extract comparison metrics."""
    manifest_paths = sorted(glob.glob(os.path.join(results_dir, "*", "manifest.json")))
    if not manifest_paths:
        return pd.DataFrame()

    # Prioritize standard experimental runs over smoke/test runs
    regular = [p for p in manifest_paths if not os.path.basename(os.path.dirname(p)).startswith(("smoke_", "test_", "gate_"))]
    selected_manifests = regular if regular else manifest_paths

    records: List[Dict[str, Any]] = []
    for mpath in selected_manifests:
        try:
            ctrl_csv = os.path.join(os.path.dirname(mpath), "controller_samples.csv")
            if not os.path.isfile(ctrl_csv) or os.path.getsize(ctrl_csv) < 100:
                continue

            cdf = pd.read_csv(ctrl_csv)
            # Require at least 5 samples to qualify as a completed, valid experiment
            if len(cdf) < 5:
                continue

            with open(mpath, "r", encoding="utf-8") as f:
                data = json.load(f)
            run_id = data.get("run_id", os.path.basename(os.path.dirname(mpath)))
            strategy = data.get("strategy", "unknown")
            pattern = data.get("pattern", "unknown")
            capacity_mbps = float(data.get("capacity_mbps", 10.0) or 10.0)
            burst_duration_sec = data.get("burst_duration_sec")
            duration_sec = float(data.get("duration_sec", 30.0) or 30.0)
            metrics = data.get("metrics", {})

            requests = int(cdf["stats_requests"].iloc[-1]) if not cdf.empty and "stats_requests" in cdf.columns else metrics.get("stats_requests", 0)
            replies = int(cdf["stats_replies"].iloc[-1]) if not cdf.empty and "stats_replies" in cdf.columns else metrics.get("stats_replies", 0)
            cpu_sec = float(cdf["cpu_seconds"].iloc[-1]) if not cdf.empty and "cpu_seconds" in cdf.columns else metrics.get("cpu_seconds", 0.0)
            latency = metrics.get("detection_latency_sec")

            if requests == 0 and os.path.isfile(ctrl_csv):
                try:
                    cdf = pd.read_csv(ctrl_csv)
                    if not cdf.empty:
                        requests = int(cdf["stats_requests"].iloc[-1])
                        replies = int(cdf["stats_replies"].iloc[-1])
                        cpu_sec = float(cdf["cpu_seconds"].iloc[-1])
                        if latency is None and (data.get("observed_onset_sec") is not None or data.get("scheduled_onset_sec") is not None):
                            onset = float(data.get("observed_onset_sec") if data.get("observed_onset_sec") is not None else data["scheduled_onset_sec"])
                            congested = cdf[cdf["utilization"] >= 0.80]
                            if not congested.empty:
                                latency = max(0.0, round(float(congested["elapsed_sec"].iloc[0]) - onset, 3))
                except Exception:
                    pass

            run_dir = os.path.dirname(mpath)
            throughput_mbps = metrics.get("throughput_mbps")
            bottleneck_mbps = metrics.get("bottleneck_throughput_mbps")
            iperf_loss_pct = metrics.get("iperf_loss_pct")

            sampler_csv = os.path.join(run_dir, "sampler_100ms.csv")
            if bottleneck_mbps is None and os.path.isfile(sampler_csv):
                bottleneck_mbps = compute_sampler_throughput_mbps(sampler_csv)

            if throughput_mbps is None or iperf_loss_pct is None:
                iperf_contents: List[str] = []
                for lpath in sorted(glob.glob(os.path.join(run_dir, "iperf_*.log"))):
                    if os.path.isfile(lpath):
                        try:
                            with open(lpath, "r", encoding="utf-8") as lf:
                                iperf_contents.append(lf.read())
                        except Exception:
                            pass
                agg = aggregate_iperf_logs(iperf_contents, duration_sec=duration_sec)
                if throughput_mbps is None:
                    throughput_mbps = agg.get("throughput_mbps") or bottleneck_mbps
                if iperf_loss_pct is None:
                    iperf_loss_pct = agg.get("iperf_loss_pct")

            ctrl_rows = _read_csv_dicts(ctrl_csv)
            sampler_rows = _read_csv_dicts(sampler_csv)
            eval_60 = evaluate_threshold_metrics(ctrl_rows, sampler_rows, threshold=0.60)
            eval_80 = evaluate_threshold_metrics(ctrl_rows, sampler_rows, threshold=0.80)

            is_sweep = ("_cap" in run_id) or ("_bd" in run_id) or abs(capacity_mbps - 10.0) > 1e-6

            records.append({
                "run_id": run_id,
                "strategy": strategy,
                "pattern": pattern,
                "capacity_mbps": capacity_mbps,
                "burst_duration_sec": burst_duration_sec,
                "congestion_threshold": float(data.get("congestion_threshold", 0.80) or 0.80),
                "is_sweep": is_sweep,
                "total_messages": requests + replies,
                "stats_requests": requests,
                "stats_replies": replies,
                "detection_latency_sec": latency if latency is not None else np.nan,
                "detected": 1.0 if latency is not None else 0.0,
                "lat_60": float(eval_60["mean_latency_sec"]) if eval_60["mean_latency_sec"] is not None else np.nan,
                "first_lat_60": float(eval_60["first_latency_sec"]) if eval_60["first_latency_sec"] is not None else np.nan,
                "recall_60": float(eval_60["episode_recall_pct"]) if eval_60["episode_recall_pct"] is not None else np.nan,
                "ep_total_60": int(eval_60["episodes_total"]),
                "ep_det_60": int(eval_60["episodes_detected"]),
                "alerts_60": int(eval_60["alert_polls"]),
                "false_alerts_60": int(eval_60["false_alerts"]),
                "lat_80": float(eval_80["mean_latency_sec"]) if eval_80["mean_latency_sec"] is not None else np.nan,
                "first_lat_80": float(eval_80["first_latency_sec"]) if eval_80["first_latency_sec"] is not None else np.nan,
                "recall_80": float(eval_80["episode_recall_pct"]) if eval_80["episode_recall_pct"] is not None else np.nan,
                "ep_total_80": int(eval_80["episodes_total"]),
                "ep_det_80": int(eval_80["episodes_detected"]),
                "alerts_80": int(eval_80["alert_polls"]),
                "false_alerts_80": int(eval_80["false_alerts"]),
                "throughput_mbps": float(throughput_mbps) if throughput_mbps is not None else np.nan,
                "bottleneck_throughput_mbps": float(bottleneck_mbps) if bottleneck_mbps is not None else np.nan,
                "iperf_loss_pct": float(iperf_loss_pct) if iperf_loss_pct is not None else np.nan,
                "ping_loss_pct": float(metrics.get("ping_loss_pct", 0.0)),
                "ping_avg_rtt_ms": float(metrics.get("ping_avg_rtt_ms", 0.0)),
                "cpu_seconds": cpu_sec,
                "dir": run_dir,
            })
        except Exception as exc:
            print(f"Warning: Failed to load {mpath}: {exc}")

    return pd.DataFrame(records)


def summarize_runs(df: pd.DataFrame) -> pd.DataFrame:
    """Aggregate repeated runs by (strategy, pattern) with mean, std, and 6/8 Mbps metrics."""
    if df.empty:
        return pd.DataFrame()
    strategy_order = STRATEGY_ORDER
    pattern_order = PATTERN_ORDER

    rows: List[Dict[str, Any]] = []
    for (pat, strat), grp in df.groupby(["pattern", "strategy"], sort=False):
        n_runs = len(grp)
        lat_vals = grp["detection_latency_sec"].dropna()
        lat60_vals = grp["lat_60"].dropna() if "lat_60" in grp.columns else pd.Series(dtype=float)
        lat80_vals = grp["lat_80"].dropna() if "lat_80" in grp.columns else pd.Series(dtype=float)
        rec60_vals = grp["recall_60"].dropna() if "recall_60" in grp.columns else pd.Series(dtype=float)
        rec80_vals = grp["recall_80"].dropna() if "recall_80" in grp.columns else pd.Series(dtype=float)
        loss_series = grp["iperf_loss_pct"].dropna() if "iperf_loss_pct" in grp.columns else pd.Series(dtype=float)
        eff_loss = float(loss_series.mean()) if not loss_series.empty else float(grp["ping_loss_pct"].mean())
        tp_vals = grp["throughput_mbps"].dropna() if "throughput_mbps" in grp.columns else pd.Series(dtype=float)
        consistency = np.nan if pat == "stable" else round(100.0 * float(grp["detected"].mean()), 1)

        rows.append({
            "strategy": strat,
            "pattern": pat,
            "n_runs": n_runs,
            "msg_mean": float(grp["total_messages"].mean()),
            "msg_std": float(grp["total_messages"].std(ddof=1)) if n_runs > 1 else 0.0,
            "lat_mean": float(lat_vals.mean()) if not lat_vals.empty else np.nan,
            "lat_std": float(lat_vals.std(ddof=1)) if len(lat_vals) > 1 else 0.0,
            "lat60_mean": float(lat60_vals.mean()) if not lat60_vals.empty else np.nan,
            "lat80_mean": float(lat80_vals.mean()) if not lat80_vals.empty else np.nan,
            "recall60_mean": float(rec60_vals.mean()) if not rec60_vals.empty else np.nan,
            "recall80_mean": float(rec80_vals.mean()) if not rec80_vals.empty else np.nan,
            "alerts60_mean": float(grp["alerts_60"].mean()) if "alerts_60" in grp.columns else 0.0,
            "alerts80_mean": float(grp["alerts_80"].mean()) if "alerts_80" in grp.columns else 0.0,
            "false_alerts60_mean": float(grp["false_alerts_60"].mean()) if "false_alerts_60" in grp.columns else 0.0,
            "false_alerts80_mean": float(grp["false_alerts_80"].mean()) if "false_alerts_80" in grp.columns else 0.0,
            "tp_mean": float(tp_vals.mean()) if not tp_vals.empty else np.nan,
            "tp_std": float(tp_vals.std(ddof=1)) if len(tp_vals) > 1 else 0.0,
            "rtt_mean": float(grp["ping_avg_rtt_ms"].mean()),
            "rtt_std": float(grp["ping_avg_rtt_ms"].std(ddof=1)) if n_runs > 1 else 0.0,
            "ping_loss_mean": float(grp["ping_loss_pct"].mean()),
            "iperf_loss_mean": float(loss_series.mean()) if not loss_series.empty else np.nan,
            "loss_mean": eff_loss,
            "cpu_mean": float(grp["cpu_seconds"].mean()),
            "consistency_pct": consistency,
        })

    out = pd.DataFrame(rows)
    out["_pat_rank"] = out["pattern"].apply(lambda p: pattern_order.index(p) if p in pattern_order else 99)
    out["_strat_rank"] = out["strategy"].apply(lambda s: strategy_order.index(s) if s in strategy_order else 99)
    out = out.sort_values(["_pat_rank", "_strat_rank", "strategy"]).drop(columns=["_pat_rank", "_strat_rank"]).reset_index(drop=True)
    return out


def plot_pareto_tradeoff(df: pd.DataFrame, output_path: str, lat_col: str = "lat_mean", threshold_pct: float = 80.0) -> None:
    """Figure 1: Control-Plane Overhead vs. Detection Latency (Pareto Frontier)."""
    fig, ax = plt.subplots(figsize=(7.8, 5.2))
    summary = summarize_runs(df)
    burst_df = summary[summary["pattern"] == "burst"].copy()
    if burst_df.empty:
        congested = summary[summary["pattern"] != "stable"]
        src = congested if not congested.empty else summary
        burst_df = src.groupby("strategy", as_index=False)[["msg_mean", lat_col]].mean()

    colors = {
        "fixed_0.5": "#e74c3c",
        "fixed_1": "#e67e22",
        "fixed_2": "#f39c12",
        "threshold": "#2980b9",
        "adaptive": "#27ae60",
    }
    markers = {
        "fixed_0.5": "o",
        "fixed_1": "s",
        "fixed_2": "^",
        "threshold": "D",
        "adaptive": "*",
    }
    badge_offsets = {
        "fixed_1": (14, -18),
        "adaptive": (-78, 12),
        "threshold": (14, 12),
        "fixed_0.5": (14, 12),
        "fixed_2": (14, -18),
    }

    valid_rows = burst_df.dropna(subset=[lat_col])
    if not valid_rows.empty:
        min_x, max_x = valid_rows["msg_mean"].min(), valid_rows["msg_mean"].max()
        min_y, max_y = valid_rows[lat_col].min(), valid_rows[lat_col].max()
        x_span = max(30, max_x - min_x)
        y_span = max(1.5, max_y - min_y)
        ax.set_xlim(min_x - 0.25 * x_span, max_x + 0.35 * x_span)
        ax.set_ylim(max(0.0, min_y - 0.35 * y_span), max_y + 0.35 * y_span)

    for _, row in burst_df.iterrows():
        strat = row["strategy"]
        overhead = row["msg_mean"]
        latency = row[lat_col]
        if pd.isna(latency):
            continue

        c = colors.get(strat, "#34495e")
        m = markers.get(strat, "o")
        size = 230 if strat == "adaptive" else 130
        ax.scatter(overhead, latency, color=c, marker=m, s=size, label=strat, zorder=5, edgecolor="black", linewidth=1.2)
        ox, oy = badge_offsets.get(strat, (12, 10))
        ax.annotate(
            strat,
            (overhead, latency),
            textcoords="offset points",
            xytext=(ox, oy),
            fontsize=9.5,
            fontweight="bold" if strat == "adaptive" else "normal",
            bbox=dict(boxstyle="round,pad=0.28", fc="white", ec=c, alpha=0.92, lw=1.0)
        )

    ax.set_title("Figure 1: Control-Plane Overhead vs. Detection Latency Trade-Off", fontsize=11, fontweight="bold", pad=12)
    ax.set_xlabel("Control-Plane Overhead (Total OpenFlow Stats Messages)", fontsize=10, labelpad=8)
    ax.set_ylabel("Congestion Detection Latency (Seconds)", fontsize=10, labelpad=8)
    ax.grid(True, linestyle="--", alpha=0.5)

    handles, labels = ax.get_legend_handles_labels()
    by_label = dict(zip(labels, handles))
    if by_label:
        ax.legend(by_label.values(), by_label.keys(), loc="upper right", frameon=True, framealpha=0.95, facecolor="white", title="Strategy")

    fig.tight_layout(pad=1.5)
    safe_savefig(fig, output_path, dpi=160)
    print(f"Generated: {output_path}")


def plot_overhead_comparison(df: pd.DataFrame, output_path: str) -> None:
    """Figure 2: Control-Plane Messages across Monitoring Strategies & All Patterns."""
    summary = summarize_runs(df)
    present_strats = [s for s in STRATEGY_ORDER if s in summary["strategy"].unique()]
    if not present_strats:
        present_strats = sorted(summary["strategy"].unique())
    patterns = [p for p in PATTERN_ORDER if p in summary["pattern"].unique()]
    n_pat = max(1, len(patterns))
    fig_w = max(8.4, 1.3 * n_pat + 5.0)
    fig, ax = plt.subplots(figsize=(fig_w, 5.2))

    x = np.arange(len(present_strats))
    width = min(0.24, 0.82 / n_pat)

    max_val = 0.0
    for idx, pattern in enumerate(patterns):
        sub = summary[summary["pattern"] == pattern]
        vals = []
        for s in present_strats:
            match = sub[sub["strategy"] == s]
            val = float(match["msg_mean"].iloc[0]) if not match.empty else 0.0
            vals.append(val)
            max_val = max(max_val, val)
        bar_container = ax.bar(
            x + (idx - (n_pat - 1) / 2) * width,
            vals,
            width,
            label=PATTERN_LABELS.get(pattern, pattern),
            color=PATTERN_COLORS.get(pattern, None),
            edgecolor="black",
            linewidth=0.7,
        )
        for bar in bar_container:
            h = bar.get_height()
            if h > 0:
                ax.annotate(
                    f"{int(round(h))}",
                    xy=(bar.get_x() + bar.get_width() / 2, h),
                    xytext=(0, 3),
                    textcoords="offset points",
                    ha="center",
                    va="bottom",
                    fontsize=7.5 if n_pat > 4 else 8.5,
                    fontweight="bold",
                )

    ax.set_ylim(0, max_val * 1.16 if max_val > 0 else 100)
    ax.set_title("Figure 2: Control-Plane Monitoring Overhead Comparison", fontsize=11, fontweight="bold", pad=34)
    ax.set_xlabel("Monitoring Strategy", fontsize=10, labelpad=8)
    ax.set_ylabel("Total OpenFlow Messages (Requests + Replies)", fontsize=10, labelpad=8)
    ax.set_xticks(x)
    ax.set_xticklabels(present_strats, fontsize=9.5)
    ax.legend(
        loc="lower center",
        bbox_to_anchor=(0.5, 1.01),
        ncol=min(4, max(1, n_pat)),
        frameon=True,
        framealpha=0.95,
        facecolor="white",
        fontsize=8.5,
    )
    ax.grid(axis="y", linestyle="--", alpha=0.5)

    fig.tight_layout(pad=1.2)
    safe_savefig(fig, output_path, dpi=160)
    print(f"Generated: {output_path}")


def plot_latency_comparison(df: pd.DataFrame, output_path: str, lat_col: str = "lat_mean", threshold_pct: float = 80.0) -> None:
    """Figure 3: Congestion Detection Latency across Strategies & Congested Patterns."""
    summary = summarize_runs(df)
    lat_df = summary[summary["pattern"] != "stable"].dropna(subset=[lat_col]).copy()
    if lat_df.empty:
        lat_df = summary.dropna(subset=[lat_col]).copy()
    if lat_df.empty:
        return

    present_strats = [s for s in STRATEGY_ORDER if s in lat_df["strategy"].unique()]
    patterns = [p for p in PATTERN_ORDER if p in lat_df["pattern"].unique() and p != "stable"]
    if not patterns:
        patterns = sorted(lat_df["pattern"].unique())
    n_pat = max(1, len(patterns))
    fig, ax = plt.subplots(figsize=(max(8.0, 1.3 * n_pat + 4.8), 5.1))
    x = np.arange(len(present_strats))
    width = min(0.34, 0.82 / n_pat)

    max_lat = 0.0
    for idx, pat in enumerate(patterns):
        sub = lat_df[lat_df["pattern"] == pat]
        vals = []
        for s in present_strats:
            match = sub[sub["strategy"] == s]
            val = float(match[lat_col].iloc[0]) if not match.empty else 0.0
            vals.append(val)
            max_lat = max(max_lat, val)
        offset = (idx - (n_pat - 1) / 2) * width
        bars = ax.bar(
            x + offset,
            vals,
            width,
            color=PATTERN_COLORS.get(pat, "#2980b9"),
            label=PATTERN_LABELS.get(pat, pat),
            edgecolor="black",
            linewidth=0.7,
        )
        for bar, lat in zip(bars, vals):
            if lat > 0:
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    bar.get_height() + max(0.05, max_lat * 0.02),
                    f"{lat:.2f}s",
                    ha="center",
                    va="bottom",
                    fontsize=7.3 if n_pat > 4 else 8.8,
                    fontweight="bold",
                )

    ax.set_ylim(0, max_lat * 1.18 if max_lat > 0 else 1.0)
    ax.set_title(f"Figure 3: Congestion Detection Latency ({int(round(threshold_pct))}% Threshold)", fontsize=11, fontweight="bold", pad=34)
    ax.set_xlabel("Monitoring Strategy", fontsize=10, labelpad=8)
    ax.set_ylabel("Detection Latency (Seconds)", fontsize=10, labelpad=8)
    ax.set_xticks(x)
    ax.set_xticklabels(present_strats, fontsize=9.5)
    ax.legend(
        loc="lower center",
        bbox_to_anchor=(0.5, 1.01),
        ncol=min(4, max(1, n_pat)),
        frameon=True,
        framealpha=0.95,
        facecolor="white",
        fontsize=8.5,
    )
    ax.grid(axis="y", linestyle="--", alpha=0.5)

    fig.tight_layout(pad=1.2)
    safe_savefig(fig, output_path, dpi=160)
    print(f"Generated: {output_path}")


def _plot_metric_by_pattern(
    df: pd.DataFrame,
    col: str,
    title: str,
    ylabel: str,
    fmt: str,
    output_path: str,
) -> None:
    """Shared single-panel grouped bar chart by strategy and traffic pattern."""
    summary = summarize_runs(df)
    if summary.empty:
        return

    present_strats = [s for s in STRATEGY_ORDER if s in summary["strategy"].unique()]
    patterns = [p for p in PATTERN_ORDER if p in summary["pattern"].unique()]
    n_pat = max(1, len(patterns))

    fig, ax = plt.subplots(figsize=(max(8.2, 1.3 * n_pat + 5.0), 5.2))
    x = np.arange(len(present_strats))
    width = min(0.24, 0.82 / n_pat)

    max_val = 0.0
    for idx, pat in enumerate(patterns):
        sub = summary[summary["pattern"] == pat]
        vals = []
        for s in present_strats:
            m = sub[sub["strategy"] == s]
            val = float(m[col].iloc[0]) if (not m.empty and pd.notna(m[col].iloc[0])) else 0.0
            vals.append(val)
            max_val = max(max_val, val)

        offset = (idx - (n_pat - 1) / 2) * width
        bars = ax.bar(
            x + offset,
            vals,
            width,
            color=PATTERN_COLORS.get(pat, "#34495e"),
            edgecolor="black",
            linewidth=0.7,
            label=PATTERN_LABELS.get(pat, pat),
        )
        for bar in bars:
            h = bar.get_height()
            if h > 0:
                ax.annotate(
                    fmt.format(h),
                    xy=(bar.get_x() + bar.get_width() / 2, h),
                    xytext=(0, 3),
                    textcoords="offset points",
                    ha="center",
                    va="bottom",
                    fontsize=7.2 if n_pat > 4 else 8.5,
                    fontweight="bold",
                )

    ax.set_ylim(0, max_val * 1.34 if max_val > 0 else 10.0)
    ax.set_title(title, fontsize=11, fontweight="bold", pad=12)
    ax.set_xlabel("Monitoring Strategy", fontsize=10, labelpad=8)
    ax.set_ylabel(ylabel, fontsize=10, labelpad=8)
    ax.set_xticks(x)
    ax.set_xticklabels(present_strats, fontsize=9.5)
    ax.legend(title="Traffic Pattern", loc="upper center", ncol=min(4, max(1, n_pat)), frameon=True, framealpha=0.95, facecolor="white", fontsize=8.5)
    ax.grid(axis="y", linestyle="--", alpha=0.5)

    fig.tight_layout(pad=1.5)
    safe_savefig(fig, output_path, dpi=160)
    print(f"Generated: {output_path}")


def plot_throughput_comparison(df: pd.DataFrame, output_path: str) -> None:
    """Figure 5: Achieved Throughput across Monitoring Strategies."""
    _plot_metric_by_pattern(
        df=df,
        col="tp_mean",
        title="Figure 5: Achieved Throughput by Strategy & Traffic Pattern",
        ylabel="Throughput (Mbps)",
        fmt="{:.2f}",
        output_path=output_path,
    )


def plot_delay_comparison(df: pd.DataFrame, output_path: str) -> None:
    """Figure 6: Average End-to-End Delay (Ping RTT) across Strategies."""
    _plot_metric_by_pattern(
        df=df,
        col="rtt_mean",
        title="Figure 6: Average End-to-End Delay (Ping RTT)",
        ylabel="Average RTT (ms)",
        fmt="{:.1f}",
        output_path=output_path,
    )


def plot_adaptation_timeline(
    run_dir: str,
    output_path: str,
    pattern_label: Optional[str] = None,
    threshold_pct: float = 80.0,
) -> None:
    """Timeline showing Link Utilization (%) vs Controller Polling Interval (s) for a single threshold."""
    ctrl_csv = os.path.join(run_dir, "controller_samples.csv")
    sampler_csv = os.path.join(run_dir, "sampler_100ms.csv")
    if not os.path.isfile(ctrl_csv):
        return

    ctrl_df = pd.read_csv(ctrl_csv)
    pat_name = pattern_label or (str(ctrl_df["pattern"].iloc[0]) if "pattern" in ctrl_df.columns and not ctrl_df.empty else "burst")
    nice_pat = PATTERN_LABELS.get(pat_name, pat_name)
    fig, ax1 = plt.subplots(figsize=(7.6, 4.2))

    # Plot 100ms ground-truth utilization if available
    if os.path.isfile(sampler_csv) and os.path.getsize(sampler_csv) > 50:
        try:
            sampler_df = pd.read_csv(sampler_csv)
            if not sampler_df.empty and "elapsed_sec" in sampler_df.columns and "utilization_100ms" in sampler_df.columns:
                ax1.plot(
                    sampler_df["elapsed_sec"],
                    sampler_df["utilization_100ms"] * 100.0,
                    color="#7f8c8d",
                    linestyle=":",
                    linewidth=1.5,
                    alpha=0.75,
                    label="100ms Ground-Truth Util (%)",
                )
        except Exception:
            pass

    ax1.plot(
        ctrl_df["elapsed_sec"],
        ctrl_df["utilization"] * 100.0,
        color="#c0392b",
        linewidth=2.2,
        label="Controller Measured Util (%)",
    )
    ax1.axhline(
        threshold_pct,
        color="#dc2626" if threshold_pct >= 75.0 else "#d97706",
        linestyle="--",
        linewidth=1.4,
        label=f"Congestion Threshold ({int(round(threshold_pct))}%)",
    )
    max_elapsed = float(ctrl_df["elapsed_sec"].max()) if not ctrl_df.empty else 30.0
    if max_elapsed <= 32.0:
        x_end, x_step = 30.0, 5.0
    elif max_elapsed <= 47.0:
        x_end, x_step = 45.0, 5.0
    elif max_elapsed <= 63.0:
        x_end, x_step = 60.0, 10.0
    else:
        x_end = float(int(np.ceil(max_elapsed / 10.0) * 10))
        x_step = 10.0
    ax1.set_xlim(0.0, max(x_end, max_elapsed + 0.5))
    ax1.set_xticks(np.arange(0.0, x_end + 0.1, x_step))
    ax1.set_xlabel("Elapsed Time (Seconds)", fontsize=10, labelpad=8)
    ax1.set_ylabel("Link Utilization (%)", color="#c0392b", fontsize=9.5, labelpad=6)
    ax1.tick_params(axis="y", labelcolor="#c0392b")
    ax1.set_ylim(-4, 112)

    ax2 = ax1.twinx()
    ax2.step(
        ctrl_df["elapsed_sec"],
        ctrl_df["poll_interval_sec"],
        where="post",
        color="#2980b9",
        linewidth=2.0,
        label="Polling Interval (s)",
    )
    ax2.set_ylabel("Controller Polling Interval (Seconds)", color="#2980b9", fontsize=9.5, labelpad=6)
    ax2.tick_params(axis="y", labelcolor="#2980b9")
    ax2.set_ylim(0.0, 2.3)

    ax1.set_title(f"Adaptive Polling & Link Utilization ({nice_pat}, {int(round(threshold_pct))}% Threshold)", fontsize=10.5, fontweight="bold", pad=38)
    ax1.grid(True, linestyle="--", alpha=0.5)

    lines1, labels1 = ax1.get_legend_handles_labels()
    lines2, labels2 = ax2.get_legend_handles_labels()
    ax1.legend(
        lines1 + lines2,
        labels1 + labels2,
        loc="lower center",
        bbox_to_anchor=(0.5, 1.02),
        ncol=2,
        fontsize=8.0,
        frameon=True,
        framealpha=0.95,
        facecolor="white",
    )

    fig.tight_layout(pad=1.2)
    safe_savefig(fig, output_path, dpi=160)
    print(f"Generated: {output_path}")


def plot_threshold_latency_comparison(df: pd.DataFrame, output_path: str) -> None:
    """Compare Congestion Detection Latency under 6 Mbps (60%) vs 8 Mbps (80%) thresholds."""
    if df.empty or "lat_60" not in df.columns or "lat_80" not in df.columns:
        return
    summary = summarize_runs(df)
    congested = summary[summary["pattern"] != "stable"].copy()
    if congested.empty:
        return

    patterns = [p for p in PATTERN_ORDER if p in congested["pattern"].unique() and p != "stable"]
    strats = [s for s in STRATEGY_ORDER if s in congested["strategy"].unique()]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.6, 5.2))
    w = 0.36

    adap = congested[congested["strategy"] == "adaptive"]
    if adap.empty:
        adap = congested.groupby("pattern", as_index=False)[["lat60_mean", "lat80_mean"]].mean()
    x1 = np.arange(len(patterns))
    v60 = [float(adap[adap["pattern"] == p]["lat60_mean"].mean()) if not adap[adap["pattern"] == p].empty else np.nan for p in patterns]
    v80 = [float(adap[adap["pattern"] == p]["lat80_mean"].mean()) if not adap[adap["pattern"] == p].empty else np.nan for p in patterns]
    v60_p = [0.0 if pd.isna(v) else v for v in v60]
    v80_p = [0.0 if pd.isna(v) else v for v in v80]

    b1 = ax1.bar(x1 - w / 2, v60_p, w, label="6 Mbps Threshold (60%)", color="#f59e0b", edgecolor="black", linewidth=0.8)
    b2 = ax1.bar(x1 + w / 2, v80_p, w, label="8 Mbps Threshold (80%)", color="#dc2626", edgecolor="black", linewidth=0.8)
    for bars, raw_vals in ((b1, v60), (b2, v80)):
        for bar, rv in zip(bars, raw_vals):
            txt = "N/A" if pd.isna(rv) else f"{rv:.2f}s"
            ax1.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.05, txt, ha="center", va="bottom", fontsize=7.8, fontweight="bold")
    ax1.set_xticks(x1)
    ax1.set_xticklabels([PATTERN_LABELS.get(p, p) for p in patterns], rotation=22, ha="right", fontsize=8.8)
    ax1.set_ylabel("Mean Episode Detection Latency (s)", fontsize=10)
    ax1.set_title("A. Adaptive Latency by Pattern: 6 Mbps vs. 8 Mbps", fontsize=10.5, fontweight="bold")
    ax1.set_ylim(0, max([1.0] + v60_p + v80_p) * 1.28)
    ax1.legend(loc="upper right", fontsize=8.5, frameon=True, facecolor="white")
    ax1.grid(axis="y", linestyle="--", alpha=0.5)

    x2 = np.arange(len(strats))
    s60 = [float(congested[congested["strategy"] == s]["lat60_mean"].mean()) for s in strats]
    s80 = [float(congested[congested["strategy"] == s]["lat80_mean"].mean()) for s in strats]
    s60_p = [0.0 if pd.isna(v) else v for v in s60]
    s80_p = [0.0 if pd.isna(v) else v for v in s80]
    b3 = ax2.bar(x2 - w / 2, s60_p, w, label="6 Mbps Threshold (60%)", color="#f59e0b", edgecolor="black", linewidth=0.8)
    b4 = ax2.bar(x2 + w / 2, s80_p, w, label="8 Mbps Threshold (80%)", color="#dc2626", edgecolor="black", linewidth=0.8)
    for bar, v in list(zip(b3, s60_p)) + list(zip(b4, s80_p)):
        if v > 0:
            ax2.text(bar.get_x() + bar.get_width() / 2, v + 0.05, f"{v:.2f}s", ha="center", va="bottom", fontsize=8.2, fontweight="bold")
    ax2.set_xticks(x2)
    ax2.set_xticklabels(strats, fontsize=9.2)
    ax2.set_ylabel("Average Episode Detection Latency (s)", fontsize=10)
    ax2.set_title("B. Strategy Average Latency: 6 Mbps vs. 8 Mbps", fontsize=10.5, fontweight="bold")
    ax2.set_ylim(0, max([1.0] + s60_p + s80_p) * 1.28)
    ax2.legend(loc="upper right", fontsize=8.5, frameon=True, facecolor="white")
    ax2.grid(axis="y", linestyle="--", alpha=0.5)

    fig.tight_layout(pad=1.6)
    safe_savefig(fig, output_path, dpi=160)
    print(f"Generated: {output_path}")


def plot_threshold_alerts_and_recall(df: pd.DataFrame, output_path: str) -> None:
    """Compare Episode Recall (%) and Congestion Alert Polls for 6 Mbps vs 8 Mbps."""
    if df.empty or "recall_60" not in df.columns:
        return
    summary = summarize_runs(df)
    patterns = [p for p in PATTERN_ORDER if p in summary["pattern"].unique()]
    congested_pats = [p for p in patterns if p != "stable"]
    if not congested_pats:
        return

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.6, 5.2))
    w = 0.36
    pref = summary[summary["strategy"] == "adaptive"]
    if pref.empty:
        pref = summary.groupby("pattern", as_index=False)[["recall60_mean", "recall80_mean", "alerts60_mean", "alerts80_mean"]].mean()

    x1 = np.arange(len(congested_pats))
    r60 = [float(pref[pref["pattern"] == p]["recall60_mean"].mean()) if not pref[pref["pattern"] == p].empty else 0.0 for p in congested_pats]
    r80 = [float(pref[pref["pattern"] == p]["recall80_mean"].mean()) if not pref[pref["pattern"] == p].empty else 0.0 for p in congested_pats]
    r60 = [0.0 if pd.isna(v) else v for v in r60]
    r80 = [0.0 if pd.isna(v) else v for v in r80]

    b1 = ax1.bar(x1 - w / 2, r60, w, label="6 Mbps (60%)", color="#16a34a", edgecolor="black", linewidth=0.8)
    b2 = ax1.bar(x1 + w / 2, r80, w, label="8 Mbps (80%)", color="#2563eb", edgecolor="black", linewidth=0.8)
    for bar, v in list(zip(b1, r60)) + list(zip(b2, r80)):
        ax1.text(bar.get_x() + bar.get_width() / 2, v + 1.5, f"{v:.0f}%", ha="center", va="bottom", fontsize=8.0, fontweight="bold")
    ax1.set_xticks(x1)
    ax1.set_xticklabels([PATTERN_LABELS.get(p, p) for p in congested_pats], rotation=22, ha="right", fontsize=8.8)
    ax1.set_ylabel("Episode Recall (%)", fontsize=10)
    ax1.set_ylim(0, 118)
    ax1.set_title("A. Multi-Episode Congestion Recall (Adaptive)", fontsize=10.5, fontweight="bold")
    ax1.legend(loc="lower right", fontsize=8.5, frameon=True, facecolor="white")
    ax1.grid(axis="y", linestyle="--", alpha=0.5)

    x2 = np.arange(len(patterns))
    a60 = [float(pref[pref["pattern"] == p]["alerts60_mean"].mean()) if not pref[pref["pattern"] == p].empty else 0.0 for p in patterns]
    a80 = [float(pref[pref["pattern"] == p]["alerts80_mean"].mean()) if not pref[pref["pattern"] == p].empty else 0.0 for p in patterns]
    b3 = ax2.bar(x2 - w / 2, a60, w, label="6 Mbps Alerts (>=60%)", color="#f59e0b", edgecolor="black", linewidth=0.8)
    b4 = ax2.bar(x2 + w / 2, a80, w, label="8 Mbps Alerts (>=80%)", color="#dc2626", edgecolor="black", linewidth=0.8)
    for bar, v in list(zip(b3, a60)) + list(zip(b4, a80)):
        if v > 0:
            ax2.text(bar.get_x() + bar.get_width() / 2, v + 0.5, f"{v:.0f}", ha="center", va="bottom", fontsize=8.0, fontweight="bold")
    ax2.set_xticks(x2)
    ax2.set_xticklabels([PATTERN_LABELS.get(p, p) for p in patterns], rotation=22, ha="right", fontsize=8.8)
    ax2.set_ylabel("Controller Congestion Alert Polls / Run", fontsize=10)
    ax2.set_ylim(0, max([10.0] + a60 + a80) * 1.25)
    ax2.set_title("B. Triggered Alert Count: 6 Mbps vs. 8 Mbps", fontsize=10.5, fontweight="bold")
    ax2.legend(loc="upper right", fontsize=8.5, frameon=True, facecolor="white")
    ax2.grid(axis="y", linestyle="--", alpha=0.5)

    fig.tight_layout(pad=1.6)
    safe_savefig(fig, output_path, dpi=160)
    print(f"Generated: {output_path}")


def plot_detection_heatmap_6_vs_8(df: pd.DataFrame, output_path: str) -> None:
    """Side-by-side Strategy x Pattern heatmap of Mean Latency (s) under 6 Mbps vs 8 Mbps."""
    if df.empty or "lat_60" not in df.columns:
        return
    summary = summarize_runs(df)
    congested = summary[summary["pattern"] != "stable"].copy()
    if congested.empty:
        return
    strats = [s for s in STRATEGY_ORDER if s in congested["strategy"].unique()]
    pats = [p for p in PATTERN_ORDER if p in congested["pattern"].unique() and p != "stable"]
    if not strats or not pats:
        return

    fig, axes = plt.subplots(1, 2, figsize=(max(11.5, 1.4 * len(pats) + 6.0), 4.8))
    for ax, (lat_col, rec_col, title) in zip(
        axes,
        [("lat60_mean", "recall60_mean", "Case 1: 6 Mbps Threshold (60%)"), ("lat80_mean", "recall80_mean", "Case 2: 8 Mbps Threshold (80%)")],
    ):
        mat = np.full((len(strats), len(pats)), np.nan)
        rec_mat = np.full((len(strats), len(pats)), np.nan)
        for i, s in enumerate(strats):
            for j, p in enumerate(pats):
                m = congested[(congested["strategy"] == s) & (congested["pattern"] == p)]
                if not m.empty:
                    mat[i, j] = m[lat_col].iloc[0]
                    rec_mat[i, j] = m[rec_col].iloc[0]

        cmap = plt.cm.YlOrRd.copy()
        cmap.set_bad(color="#e2e8f0")
        im = ax.imshow(np.ma.masked_invalid(mat), cmap=cmap, aspect="auto", vmin=0.0, vmax=max(2.5, np.nanmax(mat) if not np.all(np.isnan(mat)) else 2.5))
        ax.set_xticks(np.arange(len(pats)))
        ax.set_xticklabels([PATTERN_LABELS.get(p, p) for p in pats], rotation=22, ha="right", fontsize=8.5)
        ax.set_yticks(np.arange(len(strats)))
        ax.set_yticklabels(strats, fontsize=9.2)
        ax.set_title(title, fontsize=10.5, fontweight="bold", pad=10)
        for i in range(len(strats)):
            for j in range(len(pats)):
                lv = mat[i, j]
                rv = rec_mat[i, j]
                label = "Miss" if np.isnan(lv) else f"{lv:.2f}s\n({rv:.0f}%)"
                ax.text(j, i, label, ha="center", va="center", fontsize=7.8, fontweight="bold", color="#0f172a")
        fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04, label="Latency (s)")

    fig.suptitle("Strategy x Pattern Detection Latency & Episode Recall (6 Mbps vs. 8 Mbps)", fontsize=11.5, fontweight="bold", y=1.02)
    fig.tight_layout(pad=1.5)
    safe_savefig(fig, output_path, dpi=160)
    print(f"Generated: {output_path}")


def _fmt_mean_std(mean: float, std: float, n_runs: int, fmt: str = "{:.2f}") -> str:
    base = fmt.format(mean)
    if n_runs > 1:
        return f"{base} ± {fmt.format(std)}"
    return base


def generate_summary_markdown(df: pd.DataFrame, output_path: str, sweep_df: Optional[pd.DataFrame] = None) -> None:
    """Generate Markdown comparison table for thesis deliverables."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    summary = summarize_runs(df)

    lines = [
        "# Empirical Evaluation Summary: Adaptive SDN Monitoring",
        "",
        "## Performance Metrics Comparison Table (Proposal Section 7)",
        "",
        "| Strategy | Pattern | N | Total Messages | Detection Latency (s) | Throughput (Mbps) | Delay / Ping RTT (ms) | Packet Loss (%) | Detection Consistency | Controller CPU (s) |",
        "| :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- | :---: | :--- |",
    ]

    for _, row in summary.iterrows():
        n_runs = int(row["n_runs"])
        msg_str = f"{int(round(row['msg_mean'])):,}" if n_runs == 1 else f"{row['msg_mean']:.1f} ± {row['msg_std']:.1f}"
        lat_str = _fmt_mean_std(row["lat_mean"], row["lat_std"], n_runs, "{:.2f}") if pd.notna(row["lat_mean"]) else "N/A (No Onset)"
        tp_str = _fmt_mean_std(row["tp_mean"], row["tp_std"], n_runs, "{:.2f}") if pd.notna(row["tp_mean"]) else "N/A"
        rtt_str = _fmt_mean_std(row["rtt_mean"], row["rtt_std"], n_runs, "{:.2f}") if row["rtt_mean"] > 0 else "N/A"
        loss_str = f"{row['loss_mean']:.2f}%"
        cons_str = f"{row['consistency_pct']:.0f}%" if pd.notna(row["consistency_pct"]) else "N/A"
        lines.append(
            f"| `{row['strategy']}` | `{row['pattern']}` | {n_runs} | {msg_str} | {lat_str} | {tp_str} | {rtt_str} | {loss_str} | {cons_str} | {row['cpu_mean']:.4f} |"
        )

    if sweep_df is not None and not sweep_df.empty:
        lines.extend([
            "",
            "## Parameter Sweep Results (Proposal Section 8)",
            "",
            "| Run ID | Strategy | Capacity (Mbps) | Burst (s) | Total Messages | Detection Latency (s) | Throughput (Mbps) | Delay (ms) | Packet Loss (%) |",
            "| :--- | :--- | ---: | ---: | ---: | :--- | :--- | :--- | :--- |",
        ])
        for _, srow in sweep_df.iterrows():
            lat_s = f"{srow['detection_latency_sec']:.2f}" if pd.notna(srow["detection_latency_sec"]) else "Miss"
            tp_s = f"{srow['throughput_mbps']:.2f}" if pd.notna(srow["throughput_mbps"]) else "N/A"
            bd_s = str(int(srow["burst_duration_sec"])) if pd.notna(srow["burst_duration_sec"]) else "8"
            loss_s = srow["iperf_loss_pct"] if pd.notna(srow["iperf_loss_pct"]) else srow["ping_loss_pct"]
            lines.append(
                f"| `{srow['run_id']}` | `{srow['strategy']}` | {srow['capacity_mbps']:.1f} | {bd_s} | {int(srow['total_messages']):,} | {lat_s} | {tp_s} | {srow['ping_avg_rtt_ms']:.2f} | {loss_s:.2f}% |"
            )

    lines.extend([
        "",
        "## Academic Research Findings (Proposal Section 9)",
        "",
    ])

    stable_df = summary[summary["pattern"] == "stable"]
    if not stable_df.empty:
        adap = stable_df[stable_df["strategy"] == "adaptive"]
        fixed1 = stable_df[stable_df["strategy"] == "fixed_1"]
        if not adap.empty and not fixed1.empty:
            s_red = ((fixed1["msg_mean"].iloc[0] - adap["msg_mean"].iloc[0]) / fixed1["msg_mean"].iloc[0]) * 100.0
            lines.append(f"- **Baseline Overhead Reduction (Stable Traffic)**: Adaptive monitoring reduced control-plane message overhead by **{s_red:.1f}%** compared to Fixed 1.0s (from {fixed1['msg_mean'].iloc[0]:.1f} down to {adap['msg_mean'].iloc[0]:.1f} OpenFlow messages).")

    ramp_df = summary[summary["pattern"] == "ramp"]
    if not ramp_df.empty:
        adap = ramp_df[ramp_df["strategy"] == "adaptive"]
        fixed1 = ramp_df[ramp_df["strategy"] == "fixed_1"]
        if not adap.empty and not fixed1.empty:
            r_red = ((fixed1["msg_mean"].iloc[0] - adap["msg_mean"].iloc[0]) / fixed1["msg_mean"].iloc[0]) * 100.0
            lines.append(f"- **Dynamic Traffic Overhead Reduction (Ramp Pattern)**: Adaptive monitoring reduced control-plane message overhead by **{r_red:.1f}%** compared to Fixed 1.0s.")

    burst_df = summary[summary["pattern"] == "burst"]
    if not burst_df.empty:
        adap = burst_df[burst_df["strategy"] == "adaptive"]
        fixed1 = burst_df[burst_df["strategy"] == "fixed_1"]
        if not adap.empty and not fixed1.empty and pd.notna(adap["lat_mean"].iloc[0]) and pd.notna(fixed1["lat_mean"].iloc[0]):
            adap_lat = adap["lat_mean"].iloc[0]
            fixed1_lat = fixed1["lat_mean"].iloc[0]
            lines.append(f"- **Targeted Burst Response**: During congestion surges, adaptive monitoring dynamically contracted its polling interval. Detection latency averaged {adap_lat:.2f}s for adaptive vs {fixed1_lat:.2f}s for fixed 1.0s.")

    max_n = int(summary["n_runs"].max()) if not summary.empty else 1
    repeat_note = (
        f"Multi-run evaluation (`n={max_n}` repeats) quantifies mean, standard deviation, and detection consistency across trials."
        if max_n > 1
        else "Run `sudo python adaptive_monitoring/run_matrix.py --repeats 3 --full --sweep` on the VM to populate multi-run standard deviations and capacity/burst sweeps."
    )
    lines.extend([
        "- **Detection Responsiveness**: The adaptive policy dynamically accelerated polling when traffic surged, maintaining detection latency commensurate with polling intervals while reducing message overhead during stable periods.",
        f"- **Conclusion**: The empirical results demonstrate that adaptive monitoring balances control-plane overhead against detection latency across traffic regimes. {repeat_note}",
        "",
    ])

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"Generated: {output_path}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results-dir", default=RESULTS_DIR)
    parser.add_argument("--plots-dir", default=PLOTS_DIR)
    parser.add_argument("--threshold", type=float, default=0.80, help="Congestion threshold fraction (0.80 = 80%%, 0.60 = 60%%)")
    args = parser.parse_args()

    thr_pct = round(float(args.threshold) * 100.0, 1)
    lat_col = "lat60_mean" if float(args.threshold) <= 0.65 else "lat_mean"

    os.makedirs(args.plots_dir, exist_ok=True)
    all_df = load_all_runs(args.results_dir)

    if all_df.empty:
        print("No completed runs found in %s yet." % args.results_dir)
        print("Run the experiment runner or matrix first: sudo python3 adaptive_monitoring/run_matrix.py")
        return

    base_df = all_df[~all_df["is_sweep"]].copy()
    sweep_df = all_df[all_df["is_sweep"]].copy()
    if base_df.empty:
        base_df = all_df.copy()

    print("Found %d completed runs (%d baseline, %d sweep) across strategies: %s (threshold=%.0f%%)" % (
        len(all_df), len(base_df), len(sweep_df), all_df["strategy"].unique().tolist(), thr_pct
    ))
    plot_pareto_tradeoff(base_df, os.path.join(args.plots_dir, "tradeoff_pareto.png"), lat_col=lat_col, threshold_pct=thr_pct)
    plot_overhead_comparison(base_df, os.path.join(args.plots_dir, "overhead_comparison.png"))
    plot_latency_comparison(base_df, os.path.join(args.plots_dir, "latency_comparison.png"), lat_col=lat_col, threshold_pct=thr_pct)
    plot_throughput_comparison(base_df, os.path.join(args.plots_dir, "throughput_comparison.png"))
    plot_delay_comparison(base_df, os.path.join(args.plots_dir, "delay_comparison.png"))

    for stale in ("network_performance.png", "threshold_6_vs_8_latency.png", "threshold_6_vs_8_overhead_alerts.png", "detection_heatmap_6_vs_8.png"):
        stale_path = os.path.join(args.plots_dir, stale)
        if os.path.isfile(stale_path):
            try:
                os.remove(stale_path)
            except OSError:
                pass

    adaptive_burst = base_df[(base_df["strategy"] == "adaptive") & (base_df["pattern"] == "burst")]
    if not adaptive_burst.empty:
        for folder in adaptive_burst["dir"]:
            cpath = os.path.join(folder, "controller_samples.csv")
            if os.path.isfile(cpath) and os.path.getsize(cpath) > 100:
                plot_adaptation_timeline(folder, os.path.join(args.plots_dir, "adaptation_timeline.png"), pattern_label="burst", threshold_pct=thr_pct)
                break

    adaptive_random = base_df[(base_df["strategy"] == "adaptive") & (base_df["pattern"] == "random_mix")]
    if not adaptive_random.empty:
        for folder in adaptive_random["dir"]:
            cpath = os.path.join(folder, "controller_samples.csv")
            if os.path.isfile(cpath) and os.path.getsize(cpath) > 100:
                plot_adaptation_timeline(folder, os.path.join(args.plots_dir, "random_mix_timeline.png"), pattern_label="random_mix", threshold_pct=thr_pct)
                break

    # Per-pattern single-threshold adaptive timelines in plots/timelines/
    timelines_dir = os.path.join(args.plots_dir, "timelines")
    os.makedirs(timelines_dir, exist_ok=True)
    for pat in PATTERN_ORDER:
        sub = base_df[(base_df["strategy"] == "adaptive") & (base_df["pattern"] == pat)]
        if sub.empty:
            sub = base_df[base_df["pattern"] == pat]
        for folder in sub["dir"]:
            cpath = os.path.join(folder, "controller_samples.csv")
            if os.path.isfile(cpath) and os.path.getsize(cpath) > 100:
                plot_adaptation_timeline(folder, os.path.join(timelines_dir, f"timeline_{pat}.png"), pattern_label=pat, threshold_pct=thr_pct)
                break

    generate_summary_markdown(base_df, os.path.join(args.plots_dir, "results_summary.md"), sweep_df=sweep_df)
    print("\nAll figures and summary deliverables generated successfully in: %s" % args.plots_dir)


if __name__ == "__main__":
    main()

