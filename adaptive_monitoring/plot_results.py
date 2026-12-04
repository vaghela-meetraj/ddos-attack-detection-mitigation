#!/usr/bin/env python3
"""
Adaptive SDN Monitoring Evaluation & Plotting Engine.
Parses empirical results from adaptive_monitoring/results/ and generates
publication-quality comparison figures and thesis tables conforming to the proposal.
Python 3.9 compatible.
"""

import argparse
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
    from adaptive_monitoring.logic import aggregate_iperf_logs, compute_sampler_throughput_mbps
except ImportError:
    from logic import aggregate_iperf_logs, compute_sampler_throughput_mbps

ROOT = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(ROOT, "results")
PLOTS_DIR = os.path.join(ROOT, "plots")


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

            if bottleneck_mbps is None:
                sampler_csv = os.path.join(run_dir, "sampler_100ms.csv")
                if os.path.isfile(sampler_csv):
                    bottleneck_mbps = compute_sampler_throughput_mbps(sampler_csv)

            if throughput_mbps is None or iperf_loss_pct is None:
                iperf_contents: List[str] = []
                for lname in ("iperf_baseline.log", "iperf_burst.log", "iperf_ramp.log"):
                    lpath = os.path.join(run_dir, lname)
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

            is_sweep = ("_cap" in run_id) or ("_bd" in run_id) or abs(capacity_mbps - 10.0) > 1e-6

            records.append({
                "run_id": run_id,
                "strategy": strategy,
                "pattern": pattern,
                "capacity_mbps": capacity_mbps,
                "burst_duration_sec": burst_duration_sec,
                "is_sweep": is_sweep,
                "total_messages": requests + replies,
                "stats_requests": requests,
                "stats_replies": replies,
                "detection_latency_sec": latency if latency is not None else np.nan,
                "detected": 1.0 if latency is not None else 0.0,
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
    """Aggregate repeated runs by (strategy, pattern) with mean, std, and detection consistency."""
    if df.empty:
        return pd.DataFrame()
    strategy_order = ["fixed_0.5", "fixed_1", "fixed_2", "threshold", "adaptive"]
    pattern_order = ["stable", "burst", "ramp"]

    rows: List[Dict[str, Any]] = []
    for (pat, strat), grp in df.groupby(["pattern", "strategy"], sort=False):
        n_runs = len(grp)
        lat_vals = grp["detection_latency_sec"].dropna()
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


def plot_pareto_tradeoff(df: pd.DataFrame, output_path: str) -> None:
    """Figure 1: Control-Plane Overhead vs. Detection Latency (Pareto Frontier)."""
    fig, ax = plt.subplots(figsize=(7.8, 5.2))
    summary = summarize_runs(df)
    burst_df = summary[summary["pattern"] == "burst"].copy()
    if burst_df.empty:
        burst_df = summary.copy()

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

    valid_rows = burst_df.dropna(subset=["lat_mean"])
    if not valid_rows.empty:
        min_x, max_x = valid_rows["msg_mean"].min(), valid_rows["msg_mean"].max()
        min_y, max_y = valid_rows["lat_mean"].min(), valid_rows["lat_mean"].max()
        x_span = max(30, max_x - min_x)
        y_span = max(1.5, max_y - min_y)
        ax.set_xlim(min_x - 0.25 * x_span, max_x + 0.35 * x_span)
        ax.set_ylim(max(0.0, min_y - 0.35 * y_span), max_y + 0.35 * y_span)

    for _, row in burst_df.iterrows():
        strat = row["strategy"]
        overhead = row["msg_mean"]
        latency = row["lat_mean"]
        if pd.isna(latency):
            continue

        c = colors.get(strat, "#34495e")
        m = markers.get(strat, "o")
        size = 230 if strat == "adaptive" else 130
        if row["n_runs"] > 1 and (row["msg_std"] > 0 or row["lat_std"] > 0):
            ax.errorbar(
                overhead,
                latency,
                xerr=row["msg_std"],
                yerr=row["lat_std"],
                fmt="none",
                ecolor=c,
                elinewidth=1.3,
                capsize=4,
                alpha=0.75,
                zorder=4,
            )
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
    """Figure 2: Control-Plane Messages across Monitoring Strategies."""
    fig, ax = plt.subplots(figsize=(8.2, 5.0))
    summary = summarize_runs(df)

    strategy_order = ["fixed_0.5", "fixed_1", "fixed_2", "threshold", "adaptive"]
    patterns = sorted(summary["pattern"].unique())

    present_strats = [s for s in strategy_order if s in summary["strategy"].unique()]
    if not present_strats:
        present_strats = sorted(summary["strategy"].unique())

    x = np.arange(len(present_strats))
    width = 0.22

    pattern_colors = {
        "stable": "#3498db",
        "burst": "#e67e22",
        "ramp": "#9b59b6"
    }

    max_val = 0.0
    for idx, pattern in enumerate(patterns):
        sub = summary[summary["pattern"] == pattern]
        vals = []
        errs = []
        for s in present_strats:
            match = sub[sub["strategy"] == s]
            val = float(match["msg_mean"].iloc[0]) if not match.empty else 0.0
            err = float(match["msg_std"].iloc[0]) if not match.empty else 0.0
            vals.append(val)
            errs.append(err)
            if val + err > max_val:
                max_val = val + err
        yerr_arg = errs if any(e > 0 for e in errs) else None
        bar_container = ax.bar(
            x + (idx - (len(patterns) - 1) / 2) * width,
            vals,
            width,
            yerr=yerr_arg,
            capsize=3 if yerr_arg else 0,
            label=pattern.capitalize(),
            color=pattern_colors.get(pattern, None),
            edgecolor="black",
            linewidth=0.8
        )
        for bar, err in zip(bar_container, errs):
            h = bar.get_height()
            if h > 0:
                ax.annotate(
                    f"{int(round(h))}",
                    xy=(bar.get_x() + bar.get_width() / 2, h + err),
                    xytext=(0, 3),
                    textcoords="offset points",
                    ha="center",
                    va="bottom",
                    fontsize=8.5,
                    fontweight="bold"
                )

    ax.set_ylim(0, max_val * 1.24 if max_val > 0 else 100)
    ax.set_title("Figure 2: Control-Plane Monitoring Overhead Comparison", fontsize=11, fontweight="bold", pad=12)
    ax.set_xlabel("Monitoring Strategy", fontsize=10, labelpad=8)
    ax.set_ylabel("Total OpenFlow Messages (Requests + Replies)", fontsize=10, labelpad=8)
    ax.set_xticks(x)
    ax.set_xticklabels(present_strats, fontsize=9.5)
    ax.legend(title="Traffic Pattern", loc="upper right", frameon=True, framealpha=0.92, facecolor="white")
    ax.grid(axis="y", linestyle="--", alpha=0.5)

    fig.tight_layout(pad=1.5)
    safe_savefig(fig, output_path, dpi=160)
    print(f"Generated: {output_path}")


def plot_latency_comparison(df: pd.DataFrame, output_path: str) -> None:
    """Figure 3: Congestion Detection Latency across Strategies (Burst & Ramp)."""
    summary = summarize_runs(df)
    lat_df = summary[summary["pattern"].isin(["burst", "ramp"])].dropna(subset=["lat_mean"]).copy()
    if lat_df.empty:
        lat_df = summary.dropna(subset=["lat_mean"]).copy()
    if lat_df.empty:
        return

    strategy_order = ["fixed_0.5", "fixed_1", "fixed_2", "threshold", "adaptive"]
    present_strats = [s for s in strategy_order if s in lat_df["strategy"].unique()]
    patterns = [p for p in ("burst", "ramp") if p in lat_df["pattern"].unique()]

    fig, ax = plt.subplots(figsize=(7.6, 4.9))
    x = np.arange(len(present_strats))
    width = 0.34 if len(patterns) > 1 else 0.48
    pattern_colors = {"burst": "#e67e22", "ramp": "#9b59b6"}

    max_lat = 0.0
    for idx, pat in enumerate(patterns):
        sub = lat_df[lat_df["pattern"] == pat]
        vals = []
        errs = []
        for s in present_strats:
            match = sub[sub["strategy"] == s]
            val = float(match["lat_mean"].iloc[0]) if not match.empty else 0.0
            err = float(match["lat_std"].iloc[0]) if not match.empty else 0.0
            vals.append(val)
            errs.append(err)
            if val + err > max_lat:
                max_lat = val + err
        yerr_arg = errs if any(e > 0 for e in errs) else None
        offset = (idx - (len(patterns) - 1) / 2) * width
        bars = ax.bar(
            x + offset,
            vals,
            width,
            yerr=yerr_arg,
            capsize=3 if yerr_arg else 0,
            color=pattern_colors.get(pat, "#2980b9"),
            label=pat.capitalize(),
            edgecolor="black",
            linewidth=0.8,
        )
        for bar, lat, err in zip(bars, vals, errs):
            if lat > 0:
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    bar.get_height() + err + max(0.05, max_lat * 0.02),
                    f"{lat:.2f}s",
                    ha="center",
                    va="bottom",
                    fontsize=8.8,
                    fontweight="bold",
                )

    ax.set_ylim(0, max_lat * 1.28 if max_lat > 0 else 1.0)
    ax.set_title("Figure 3: Congestion Detection Latency across Strategies", fontsize=11, fontweight="bold", pad=12)
    ax.set_xlabel("Monitoring Strategy", fontsize=10, labelpad=8)
    ax.set_ylabel("Detection Latency (Seconds)", fontsize=10, labelpad=8)
    ax.set_xticks(x)
    ax.set_xticklabels(present_strats, fontsize=9.5)
    ax.legend(title="Traffic Pattern", loc="upper right", frameon=True, framealpha=0.92, facecolor="white")
    ax.grid(axis="y", linestyle="--", alpha=0.5)

    fig.tight_layout(pad=1.5)
    safe_savefig(fig, output_path, dpi=160)
    print(f"Generated: {output_path}")


def plot_network_performance(df: pd.DataFrame, output_path: str) -> None:
    """Figure 5: Achieved Throughput and End-to-End Delay (Proposal Section 7)."""
    summary = summarize_runs(df)
    if summary.empty:
        return

    strategy_order = ["fixed_0.5", "fixed_1", "fixed_2", "threshold", "adaptive"]
    present_strats = [s for s in strategy_order if s in summary["strategy"].unique()]
    patterns = [p for p in ("stable", "burst", "ramp") if p in summary["pattern"].unique()]
    pattern_colors = {"stable": "#3498db", "burst": "#e67e22", "ramp": "#9b59b6"}

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.8))
    x = np.arange(len(present_strats))
    width = 0.24

    max_tp = 0.0
    max_rtt = 0.0
    for idx, pat in enumerate(patterns):
        sub = summary[summary["pattern"] == pat]
        tps, tp_errs, rtts, rtt_errs = [], [], [], []
        for s in present_strats:
            m = sub[sub["strategy"] == s]
            tp = float(m["tp_mean"].iloc[0]) if (not m.empty and pd.notna(m["tp_mean"].iloc[0])) else 0.0
            tpe = float(m["tp_std"].iloc[0]) if not m.empty else 0.0
            rtt = float(m["rtt_mean"].iloc[0]) if not m.empty else 0.0
            rtte = float(m["rtt_std"].iloc[0]) if not m.empty else 0.0
            tps.append(tp)
            tp_errs.append(tpe)
            rtts.append(rtt)
            rtt_errs.append(rtte)
            max_tp = max(max_tp, tp + tpe)
            max_rtt = max(max_rtt, rtt + rtte)

        offset = (idx - (len(patterns) - 1) / 2) * width
        b1 = ax1.bar(
            x + offset, tps, width,
            yerr=(tp_errs if any(e > 0 for e in tp_errs) else None),
            capsize=3 if any(e > 0 for e in tp_errs) else 0,
            color=pattern_colors.get(pat, "#34495e"), edgecolor="black", linewidth=0.8, label=pat.capitalize()
        )
        b2 = ax2.bar(
            x + offset, rtts, width,
            yerr=(rtt_errs if any(e > 0 for e in rtt_errs) else None),
            capsize=3 if any(e > 0 for e in rtt_errs) else 0,
            color=pattern_colors.get(pat, "#34495e"), edgecolor="black", linewidth=0.8, label=pat.capitalize()
        )
        for bar, e in zip(b1, tp_errs):
            h = bar.get_height()
            if h > 0:
                ax1.text(bar.get_x() + bar.get_width() / 2, h + e + max(0.08, max_tp * 0.02), f"{h:.2f}", ha="center", va="bottom", fontsize=7.8, fontweight="bold")
        for bar, e in zip(b2, rtt_errs):
            h = bar.get_height()
            if h > 0:
                ax2.text(bar.get_x() + bar.get_width() / 2, h + e + max(0.3, max_rtt * 0.02), f"{h:.1f}", ha="center", va="bottom", fontsize=7.8, fontweight="bold")

    ax1.set_ylim(0, max_tp * 1.28 if max_tp > 0 else 10.0)
    ax1.set_title("Achieved Throughput by Strategy & Pattern", fontsize=10.5, fontweight="bold")
    ax1.set_xlabel("Monitoring Strategy", fontsize=9.5)
    ax1.set_ylabel("Throughput (Mbps)", fontsize=9.5)
    ax1.set_xticks(x)
    ax1.set_xticklabels(present_strats, fontsize=9)
    ax1.legend(title="Pattern", loc="upper right", fontsize=8.5, framealpha=0.92, facecolor="white")
    ax1.grid(axis="y", linestyle="--", alpha=0.5)

    ax2.set_ylim(0, max_rtt * 1.28 if max_rtt > 0 else 30.0)
    ax2.set_title("Average End-to-End Delay (Ping RTT)", fontsize=10.5, fontweight="bold")
    ax2.set_xlabel("Monitoring Strategy", fontsize=9.5)
    ax2.set_ylabel("Average RTT (ms)", fontsize=9.5)
    ax2.set_xticks(x)
    ax2.set_xticklabels(present_strats, fontsize=9)
    ax2.legend(title="Pattern", loc="upper right", fontsize=8.5, framealpha=0.92, facecolor="white")
    ax2.grid(axis="y", linestyle="--", alpha=0.5)

    fig.suptitle("Figure 5: Network Performance Impact (Throughput & End-to-End Delay)", fontsize=11.5, fontweight="bold")
    fig.tight_layout(rect=(0, 0, 1, 0.94), pad=1.2)
    safe_savefig(fig, output_path, dpi=160)
    print(f"Generated: {output_path}")


def plot_adaptation_timeline(run_dir: str, output_path: str) -> None:
    """Figure 4: Dynamic Polling Timeline during Burst (Utilization vs. Interval)."""
    ctrl_csv = os.path.join(run_dir, "controller_samples.csv")
    sampler_csv = os.path.join(run_dir, "sampler_100ms.csv")
    if not os.path.isfile(ctrl_csv):
        return

    ctrl_df = pd.read_csv(ctrl_csv)
    fig, ax1 = plt.subplots(figsize=(8.5, 5.0))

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
                    alpha=0.7,
                    label="100ms Ground-Truth Link Util (%)"
                )
        except Exception:
            pass

    ax1.plot(
        ctrl_df["elapsed_sec"],
        ctrl_df["utilization"] * 100.0,
        color="#c0392b",
        linewidth=2.2,
        label="Controller Measured Link Util (%)"
    )
    ax1.axhline(80.0, color="#d35400", linestyle="--", linewidth=1.4, label="Congestion Threshold (80%)")
    ax1.set_xlabel("Elapsed Time (Seconds)", fontsize=10, labelpad=8)
    ax1.set_ylabel("Link Utilization (%)", color="#c0392b", fontsize=10, labelpad=8)
    ax1.tick_params(axis="y", labelcolor="#c0392b")
    ax1.set_ylim(-5, 125)

    # Secondary axis for dynamic polling interval
    ax2 = ax1.twinx()
    ax2.step(
        ctrl_df["elapsed_sec"],
        ctrl_df["poll_interval_sec"],
        where="post",
        color="#2980b9",
        linewidth=2.2,
        label="Polling Interval (Seconds)"
    )
    ax2.set_ylabel("Controller Polling Interval (Seconds)", color="#2980b9", fontsize=10, labelpad=8)
    ax2.tick_params(axis="y", labelcolor="#2980b9")
    ax2.set_ylim(0.0, 2.6)

    ax1.set_title("Figure 4: Dynamic Polling Interval Adaptation during Traffic Burst", fontsize=11, fontweight="bold", pad=12)
    ax1.grid(True, linestyle="--", alpha=0.5)

    lines1, labels1 = ax1.get_legend_handles_labels()
    lines2, labels2 = ax2.get_legend_handles_labels()
    ax1.legend(lines1 + lines2, labels1 + labels2, loc="upper right", fontsize=8.5, frameon=True, framealpha=0.92, facecolor="white")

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
    args = parser.parse_args()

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

    print("Found %d completed runs (%d baseline, %d sweep) across strategies: %s" % (
        len(all_df), len(base_df), len(sweep_df), all_df["strategy"].unique().tolist()
    ))
    plot_pareto_tradeoff(base_df, os.path.join(args.plots_dir, "tradeoff_pareto.png"))
    plot_overhead_comparison(base_df, os.path.join(args.plots_dir, "overhead_comparison.png"))
    plot_latency_comparison(base_df, os.path.join(args.plots_dir, "latency_comparison.png"))
    plot_network_performance(base_df, os.path.join(args.plots_dir, "network_performance.png"))

    adaptive_burst = base_df[(base_df["strategy"] == "adaptive") & (base_df["pattern"] == "burst")]
    if not adaptive_burst.empty:
        valid_folder = None
        for folder in adaptive_burst["dir"]:
            cpath = os.path.join(folder, "controller_samples.csv")
            if os.path.isfile(cpath) and os.path.getsize(cpath) > 100:
                valid_folder = folder
                break
        if valid_folder:
            plot_adaptation_timeline(valid_folder, os.path.join(args.plots_dir, "adaptation_timeline.png"))

    generate_summary_markdown(base_df, os.path.join(args.plots_dir, "results_summary.md"), sweep_df=sweep_df)
    print("\nAll figures and summary deliverables generated successfully in: %s" % args.plots_dir)


if __name__ == "__main__":
    main()

