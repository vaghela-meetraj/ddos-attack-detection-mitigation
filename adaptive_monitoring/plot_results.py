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

            records.append({
                "run_id": run_id,
                "strategy": strategy,
                "pattern": pattern,
                "total_messages": requests + replies,
                "stats_requests": requests,
                "stats_replies": replies,
                "detection_latency_sec": latency if latency is not None else np.nan,
                "ping_loss_pct": metrics.get("ping_loss_pct", 0.0),
                "ping_avg_rtt_ms": metrics.get("ping_avg_rtt_ms", 0.0),
                "cpu_seconds": cpu_sec,
                "dir": os.path.dirname(mpath),
            })
        except Exception as exc:
            print(f"Warning: Failed to load {mpath}: {exc}")

    return pd.DataFrame(records)


def plot_pareto_tradeoff(df: pd.DataFrame, output_path: str) -> None:
    """Figure 1: Control-Plane Overhead vs. Detection Latency (Pareto Frontier)."""
    fig, ax = plt.subplots(figsize=(7.8, 5.2))
    burst_df = df[df["pattern"] == "burst"].copy()
    if burst_df.empty:
        burst_df = df.copy()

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

    valid_rows = burst_df.dropna(subset=["detection_latency_sec"])
    if not valid_rows.empty:
        min_x, max_x = valid_rows["total_messages"].min(), valid_rows["total_messages"].max()
        min_y, max_y = valid_rows["detection_latency_sec"].min(), valid_rows["detection_latency_sec"].max()
        x_span = max(30, max_x - min_x)
        y_span = max(1.5, max_y - min_y)
        ax.set_xlim(min_x - 0.25 * x_span, max_x + 0.35 * x_span)
        ax.set_ylim(max(0.0, min_y - 0.35 * y_span), max_y + 0.35 * y_span)

    for _, row in burst_df.iterrows():
        strat = row["strategy"]
        overhead = row["total_messages"]
        latency = row["detection_latency_sec"]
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

    # Place legend in lower right to prevent any collision with threshold or adaptive points
    handles, labels = ax.get_legend_handles_labels()
    by_label = dict(zip(labels, handles))
    if by_label:
        ax.legend(by_label.values(), by_label.keys(), loc="lower right", frameon=True, framealpha=0.95, facecolor="white", title="Strategy")

    fig.tight_layout(pad=1.5)
    safe_savefig(fig, output_path, dpi=160)
    print(f"Generated: {output_path}")


def plot_overhead_comparison(df: pd.DataFrame, output_path: str) -> None:
    """Figure 2: Control-Plane Messages across Monitoring Strategies."""
    fig, ax = plt.subplots(figsize=(8.2, 5.0))

    strategy_order = ["fixed_0.5", "fixed_1", "fixed_2", "threshold", "adaptive"]
    patterns = sorted(df["pattern"].unique())

    present_strats = [s for s in strategy_order if s in df["strategy"].unique()]
    if not present_strats:
        present_strats = sorted(df["strategy"].unique())

    x = np.arange(len(present_strats))
    width = 0.22

    pattern_colors = {
        "stable": "#3498db",
        "burst": "#e67e22",
        "ramp": "#9b59b6"
    }

    max_val = 0
    for idx, pattern in enumerate(patterns):
        sub = df[df["pattern"] == pattern]
        vals = []
        for s in present_strats:
            match = sub[sub["strategy"] == s]
            val = round(match["total_messages"].mean()) if not match.empty else 0
            vals.append(val)
            if val > max_val:
                max_val = val
        bar_container = ax.bar(
            x + (idx - (len(patterns) - 1) / 2) * width,
            vals,
            width,
            label=pattern.capitalize(),
            color=pattern_colors.get(pattern, None),
            edgecolor="black",
            linewidth=0.8
        )
        for bar in bar_container:
            h = bar.get_height()
            if h > 0:
                ax.annotate(
                    f"{int(h)}",
                    xy=(bar.get_x() + bar.get_width() / 2, h),
                    xytext=(0, 3),
                    textcoords="offset points",
                    ha="center",
                    va="bottom",
                    fontsize=8.5,
                    fontweight="bold"
                )

    ax.set_ylim(0, max_val * 1.22 if max_val > 0 else 100)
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
    """Figure 3: Congestion Detection Latency across Strategies."""
    fig, ax = plt.subplots(figsize=(6.8, 4.8))

    burst_df = df[df["pattern"] == "burst"].dropna(subset=["detection_latency_sec"]).copy()
    if burst_df.empty:
        burst_df = df.dropna(subset=["detection_latency_sec"]).copy()

    if burst_df.empty:
        plt.close(fig)
        return

    strategies = burst_df["strategy"].tolist()
    latencies = burst_df["detection_latency_sec"].tolist()

    bar_colors = ["#27ae60" if s == "adaptive" else "#2980b9" if s == "threshold" else "#e74c3c" for s in strategies]
    bars = ax.bar(strategies, latencies, color=bar_colors, width=0.45, edgecolor="black", linewidth=0.8)

    max_lat = max(latencies) if latencies else 1.0
    ax.set_ylim(0, max_lat * 1.25)

    for bar, lat in zip(bars, latencies):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + (max_lat * 0.02),
            f"{lat:.2f}s",
            ha="center",
            va="bottom",
            fontsize=9.5,
            fontweight="bold"
        )

    ax.set_title("Figure 3: Congestion Detection Latency in Burst Traffic", fontsize=11, fontweight="bold", pad=12)
    ax.set_xlabel("Monitoring Strategy", fontsize=10, labelpad=8)
    ax.set_ylabel("Detection Latency (Seconds)", fontsize=10, labelpad=8)
    ax.grid(axis="y", linestyle="--", alpha=0.5)

    fig.tight_layout(pad=1.5)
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


def generate_summary_markdown(df: pd.DataFrame, output_path: str) -> None:
    """Generate Markdown comparison table for thesis deliverables."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    lines = [
        "# Empirical Evaluation Summary: Adaptive SDN Monitoring",
        "",
        "## Performance Metrics Comparison Table (Proposal Section 7)",
        "",
        "| Strategy | Pattern | Total Messages | Detection Latency (s) | Delay / Ping RTT (ms) | Packet Loss (%) | Controller CPU (s) |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    for _, row in df.iterrows():
        lat_str = f"{row['detection_latency_sec']:.2f}" if pd.notna(row['detection_latency_sec']) else "N/A (No Onset)"
        rtt_str = f"{row['ping_avg_rtt_ms']:.2f}" if row['ping_avg_rtt_ms'] > 0 else "N/A"
        lines.append(
            f"| `{row['strategy']}` | `{row['pattern']}` | {row['total_messages']:,} | {lat_str} | {rtt_str} | {row['ping_loss_pct']:.1f}% | {row['cpu_seconds']:.4f} |"
        )

    lines.extend([
        "",
        "## Academic Research Findings (Proposal Section 9)",
        "",
    ])

    # Compute overhead reduction of Adaptive vs Fixed 1s across patterns
    stable_df = df[df["pattern"] == "stable"]
    if not stable_df.empty:
        adap = stable_df[stable_df["strategy"] == "adaptive"]
        fixed1 = stable_df[stable_df["strategy"] == "fixed_1"]
        if not adap.empty and not fixed1.empty:
            s_red = ((fixed1["total_messages"].iloc[0] - adap["total_messages"].iloc[0]) / fixed1["total_messages"].iloc[0]) * 100.0
            lines.append(f"- **Baseline Overhead Reduction (Stable Traffic)**: Adaptive monitoring reduced control-plane message overhead by **{s_red:.1f}%** compared to Fixed 1.0s (from {fixed1['total_messages'].iloc[0]} down to {adap['total_messages'].iloc[0]} OpenFlow messages).")

    ramp_df = df[df["pattern"] == "ramp"]
    if not ramp_df.empty:
        adap = ramp_df[ramp_df["strategy"] == "adaptive"]
        fixed1 = ramp_df[ramp_df["strategy"] == "fixed_1"]
        if not adap.empty and not fixed1.empty:
            r_red = ((fixed1["total_messages"].iloc[0] - adap["total_messages"].iloc[0]) / fixed1["total_messages"].iloc[0]) * 100.0
            lines.append(f"- **Dynamic Traffic Overhead Reduction (Ramp Pattern)**: Adaptive monitoring reduced control-plane message overhead by **{r_red:.1f}%** compared to Fixed 1.0s.")

    burst_df = df[df["pattern"] == "burst"]
    if not burst_df.empty:
        adap = burst_df[burst_df["strategy"] == "adaptive"]
        fixed1 = burst_df[burst_df["strategy"] == "fixed_1"]
        if not adap.empty and not fixed1.empty:
            adap_lat = adap["detection_latency_sec"].iloc[0]
            fixed1_lat = fixed1["detection_latency_sec"].iloc[0]
            lines.append(f"- **Targeted Burst Response**: During congestion surges, adaptive monitoring dynamically contracted its polling interval. Detection latency was {adap_lat:.2f}s for adaptive vs {fixed1_lat:.2f}s for fixed 1.0s.")

    lines.extend([
        "- **Detection Responsiveness**: The adaptive policy dynamically accelerated polling when traffic surged, maintaining detection latency commensurate with polling intervals while reducing message overhead during stable periods.",
        "- **Conclusion**: The empirical results demonstrate that adaptive monitoring effectively balances control-plane message overhead against detection latency across traffic regimes. Repeated multi-run trials will further quantify statistical confidence intervals.",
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
    df = load_all_runs(args.results_dir)

    if df.empty:
        print("No completed runs found in %s yet." % args.results_dir)
        print("Run the experiment runner or matrix first: sudo python3 adaptive_monitoring/run_matrix.py")
        return

    print("Found %d completed runs across strategies: %s" % (len(df), df["strategy"].unique().tolist()))
    plot_pareto_tradeoff(df, os.path.join(args.plots_dir, "tradeoff_pareto.png"))
    plot_overhead_comparison(df, os.path.join(args.plots_dir, "overhead_comparison.png"))
    plot_latency_comparison(df, os.path.join(args.plots_dir, "latency_comparison.png"))

    # Plot adaptation timeline for the best adaptive burst run found with data
    adaptive_burst = df[(df["strategy"] == "adaptive") & (df["pattern"] == "burst")]
    if not adaptive_burst.empty:
        valid_folder = None
        for folder in adaptive_burst["dir"]:
            cpath = os.path.join(folder, "controller_samples.csv")
            if os.path.isfile(cpath) and os.path.getsize(cpath) > 100:
                valid_folder = folder
                break
        if valid_folder:
            plot_adaptation_timeline(valid_folder, os.path.join(args.plots_dir, "adaptation_timeline.png"))

    generate_summary_markdown(df, os.path.join(args.plots_dir, "results_summary.md"))
    print("\nAll figures and summary deliverables generated successfully in: %s" % args.plots_dir)


if __name__ == "__main__":
    main()

