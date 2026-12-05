#!/usr/bin/env python3
"""
Plotting engine for IoT Adaptive Monitoring + ML DDoS Detection & Mitigation.
Generates overhead comparison, detection latency comparison, Pareto tradeoff,
and real-time adaptation timeline charts from artifacts/iot_adaptive/.
Python 3.9 compatible.
"""

import argparse
import glob
import json
import os
import sys
from typing import Any, Dict, List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEFAULT_RESULTS_DIR = os.path.join(ROOT, "artifacts", "iot_adaptive")
DEFAULT_PLOTS_DIR = os.path.join(DEFAULT_RESULTS_DIR, "plots")


def load_manifests(results_dir: str) -> pd.DataFrame:
    rows: List[Dict[str, Any]] = []
    for mpath in sorted(glob.glob(os.path.join(results_dir, "*", "manifest.json"))):
        with open(mpath, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        data["dir"] = os.path.dirname(mpath)
        rows.append(data)
    return pd.DataFrame(rows)


def plot_pareto(df: pd.DataFrame, out_path: str) -> None:
    attack_df = df[df["attack_type"] != "benign"].dropna(subset=["detection_latency_sec"]).copy()
    if attack_df.empty:
        return
    grouped = attack_df.groupby("strategy", as_index=False)[["total_messages", "detection_latency_sec"]].mean()

    colors = {"fixed_5": "#7f8c8d", "fixed_1": "#e67e22", "threshold": "#2980b9", "adaptive": "#27ae60"}
    markers = {"fixed_5": "v", "fixed_1": "s", "threshold": "D", "adaptive": "*"}
    offsets = {"fixed_5": (10, 6), "fixed_1": (10, -16), "threshold": (10, 10), "adaptive": (-72, 10)}

    fig, ax = plt.subplots(figsize=(8.0, 5.2))
    min_x, max_x = grouped["total_messages"].min(), grouped["total_messages"].max()
    min_y, max_y = grouped["detection_latency_sec"].min(), grouped["detection_latency_sec"].max()
    x_span = max(20.0, max_x - min_x)
    y_span = max(1.0, max_y - min_y)
    ax.set_xlim(max(0.0, min_x - 0.25 * x_span), max_x + 0.35 * x_span)
    ax.set_ylim(max(0.0, min_y - 0.25 * y_span), max_y + 0.35 * y_span)

    for _, row in grouped.iterrows():
        s = row["strategy"]
        x, y = row["total_messages"], row["detection_latency_sec"]
        c = colors.get(s, "#34495e")
        ox, oy = offsets.get(s, (10, 8))
        ax.scatter(x, y, color=c, marker=markers.get(s, "o"), s=240 if s == "adaptive" else 130, label=s, edgecolor="black", linewidth=1.2, zorder=5)
        ax.annotate(s, (x, y), xytext=(ox, oy), textcoords="offset points", fontsize=9.5, fontweight="bold" if s == "adaptive" else "normal", bbox=dict(boxstyle="round,pad=0.25", fc="white", ec=c, alpha=0.92))

    ax.set_title("IoT DDoS Defense: Control-Plane Overhead vs. Detection Latency", fontsize=11, fontweight="bold", pad=12)
    ax.set_xlabel("Total OpenFlow Stats Messages (Requests + Replies)", fontsize=10)
    ax.set_ylabel("DDoS Detection Latency (Seconds)", fontsize=10)
    ax.grid(True, linestyle="--", alpha=0.5)
    ax.legend(loc="upper right", frameon=True, framealpha=0.95, facecolor="white", title="Strategy")
    fig.tight_layout(pad=1.5)
    fig.savefig(out_path, dpi=160)
    plt.close(fig)


def plot_bars(df: pd.DataFrame, metric: str, ylabel: str, title: str, out_path: str) -> None:
    order = [s for s in ("fixed_5", "threshold", "adaptive", "fixed_1") if s in df["strategy"].unique()]
    attacks = sorted(df["attack_type"].unique())
    x = np.arange(len(order))
    width = 0.72 / max(1, len(attacks))
    fig, ax = plt.subplots(figsize=(8.2, 5.0))
    max_v = 0.0
    for idx, att in enumerate(attacks):
        sub = df[df["attack_type"] == att]
        vals = [float(sub[sub["strategy"] == s][metric].mean()) if not sub[sub["strategy"] == s].empty else 0.0 for s in order]
        max_v = max(max_v, max(vals) if vals else 0.0)
        bars = ax.bar(x + (idx - (len(attacks) - 1) / 2.0) * width, vals, width, label=att.upper(), edgecolor="black", linewidth=0.8)
        for b in bars:
            h = b.get_height()
            if h > 0:
                ax.annotate(f"{h:.2f}" if metric != "total_messages" else f"{int(round(h))}", xy=(b.get_x() + b.get_width() / 2.0, h), xytext=(0, 3), textcoords="offset points", ha="center", va="bottom", fontsize=8.5, fontweight="bold")
    ax.set_ylim(0.0, max_v * 1.32 if max_v > 0 else 10.0)
    ax.set_title(title, fontsize=11, fontweight="bold", pad=12)
    ax.set_xlabel("Monitoring Strategy", fontsize=10)
    ax.set_ylabel(ylabel, fontsize=10)
    ax.set_xticks(x)
    ax.set_xticklabels(order, fontsize=9.5)
    ax.legend(loc="upper center", ncol=len(attacks), frameon=True, framealpha=0.95, facecolor="white", title="Scenario")
    ax.grid(axis="y", linestyle="--", alpha=0.5)
    fig.tight_layout(pad=1.5)
    fig.savefig(out_path, dpi=160)
    plt.close(fig)


def plot_timeline(df: pd.DataFrame, out_path: str) -> None:
    adap = df[(df["strategy"] == "adaptive") & (df["attack_type"] != "benign")]
    if adap.empty:
        adap = df[df["strategy"] == "adaptive"]
    if adap.empty:
        return
    syn_pref = adap[adap["attack_type"] == "syn"]
    run_row = syn_pref.iloc[0] if not syn_pref.empty else adap.iloc[0]
    csv_path = os.path.join(run_row["dir"], "controller_samples.csv")
    if not os.path.isfile(csv_path):
        return
    cdf = pd.read_csv(csv_path)
    if cdf.empty:
        return

    fig, ax1 = plt.subplots(figsize=(8.6, 5.0))
    ax1.plot(cdf["elapsed_sec"], cdf["urgency_signal"] * 100.0, color="#c0392b", linewidth=2.2, label="OpenFlow Stress Signal (%)")
    if run_row.get("attack_onset_sec") is not None:
        ax1.axvline(float(run_row["attack_onset_sec"]), color="#8e44ad", linestyle="--", linewidth=1.4, label="Attack Onset")
    if run_row.get("first_detect_sec") is not None:
        ax1.axvline(float(run_row["first_detect_sec"]), color="#27ae60", linestyle="-.", linewidth=1.6, label="ML Detection + DROP")
    ax1.set_xlabel("Elapsed Time (Seconds)", fontsize=10)
    ax1.set_ylabel("Switch Urgency Signal (%)", color="#c0392b", fontsize=10)
    ax1.tick_params(axis="y", labelcolor="#c0392b")
    ax1.set_ylim(-5, 115)

    ax2 = ax1.twinx()
    ax2.step(cdf["elapsed_sec"], cdf["poll_interval_sec"], where="post", color="#2980b9", linewidth=2.2, label="Polling Interval (s)")
    ax2.set_ylabel("Polling Interval (Seconds)", color="#2980b9", fontsize=10)
    ax2.tick_params(axis="y", labelcolor="#2980b9")
    ax2.set_ylim(0.0, 2.5)

    l1, lb1 = ax1.get_legend_handles_labels()
    l2, lb2 = ax2.get_legend_handles_labels()
    ax1.legend(l1 + l2, lb1 + lb2, loc="upper right", fontsize=8.5, frameon=True, framealpha=0.95, facecolor="white")
    ax1.set_title(f"IoT Adaptive Polling Timeline ({run_row['run_id']})", fontsize=11, fontweight="bold", pad=12)
    ax1.grid(True, linestyle="--", alpha=0.5)
    fig.tight_layout(pad=1.5)
    fig.savefig(out_path, dpi=160)
    plt.close(fig)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results-dir", default=DEFAULT_RESULTS_DIR)
    parser.add_argument("--plots-dir", default=DEFAULT_PLOTS_DIR)
    args = parser.parse_args()

    os.makedirs(args.plots_dir, exist_ok=True)
    df = load_manifests(args.results_dir)
    if df.empty:
        print("No IoT adaptive manifests found in %s" % args.results_dir)
        return 1

    plot_pareto(df, os.path.join(args.plots_dir, "iot_tradeoff_pareto.png"))
    plot_bars(df, "total_messages", "Total OpenFlow Messages", "IoT Edge Control-Plane Message Overhead", os.path.join(args.plots_dir, "iot_overhead_comparison.png"))
    plot_bars(df[df["attack_type"] != "benign"], "detection_latency_sec", "DDoS Detection Latency (s)", "IoT DDoS Detection Latency by Strategy", os.path.join(args.plots_dir, "iot_latency_comparison.png"))
    plot_timeline(df, os.path.join(args.plots_dir, "iot_adaptation_timeline.png"))
    print("Generated IoT adaptive plots in %s" % args.plots_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
