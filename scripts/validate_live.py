#!/usr/bin/env python3
"""Evaluate saved Kaggle models against manifest-labelled Mininet runs."""
import argparse, glob, json, os, sys
from typing import Any, Dict, List, Optional
import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from phase15_common import label_frame, load_features, load_manifest
from preprocess_kaggle import preprocess_frame

KBPS = ["tx_kbps", "rx_kbps", "tot_kbps"]
MODEL18 = "artifacts/kaggle/best_model.joblib"
MODEL16_CANDIDATES = ["artifacts/kaggle/lightgbm_robust.joblib", "artifacts/kaggle/best_model_16feat.joblib", "artifacts/kaggle/lightgbm_16feat.joblib", "artifacts/kaggle/lightgbm_robust.pkl"]

def metric(y, pred):
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {"precision": precision_score(y, pred, zero_division=0), "recall": recall_score(y, pred, zero_division=0), "f1": f1_score(y, pred, zero_division=0), "fpr": fp / float(fp + tn) if fp + tn else 0.0}

def smooth(frame, pred):
    cols = ["datapath_id", "src_ip", "dst_ip", "port_no"]
    missing = [c for c in cols + ["timestamp"] if c not in frame]
    if missing: raise ValueError("smoothing columns missing: %s" % missing)
    work = frame[cols + ["timestamp"]].copy()
    work["prediction"] = pred.astype(int)
    ordered = work.sort_values(cols + ["timestamp"], kind="mergesort")
    previous = ordered.groupby(cols, dropna=False)["prediction"].shift(1).fillna(0).astype(int)
    return (ordered["prediction"].astype(int) & previous).reindex(work.index).fillna(0).astype(int).to_numpy()

def load_models(root, features):
    models = []
    p18 = os.path.join(root, MODEL18)
    with open(os.path.join(root, "artifacts/kaggle/best_model_meta.json"), encoding="utf-8") as f: meta = json.load(f)
    models.append({"name": "18-feature LightGBM", "path": p18, "features": meta["features"], "threshold": float(meta.get("threshold", .861)), "model": joblib.load(p18)})
    robust_meta_path = os.path.join(root, "artifacts/kaggle/lightgbm_robust_meta.json")
    robust = json.load(open(robust_meta_path, encoding="utf-8")) if os.path.isfile(robust_meta_path) else {}
    p16 = next((os.path.join(root, p) for p in MODEL16_CANDIDATES if os.path.isfile(os.path.join(root, p))), None)
    if p16:
        selected = robust.get("features", [c for c in features if c not in ("Protocol", "port_no")])
        models.append({"name": "16-feature fallback", "path": p16, "features": selected, "threshold": float(robust.get("threshold", .5)), "model": joblib.load(p16)})
    else:
        print("WARNING: 16-feature model artifact missing; searched: %s" % ", ".join(MODEL16_CANDIDATES))
    return models

def predict(info, frame):
    features = info["features"]
    missing = [c for c in features if c not in frame]
    if missing: raise ValueError("%s missing model features %s" % (info["name"], missing))
    x = frame[features].apply(pd.to_numeric, errors="coerce").fillna(0)
    model = info["model"]
    if hasattr(model, "predict_proba"):
        return (model.predict_proba(x)[:, 1] >= info["threshold"]).astype(int)
    return (model.predict(x) >= info["threshold"]).astype(int)

def plot_confusions(path, title, truth, raw, stable):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, axes = plt.subplots(1, 2, figsize=(8, 3.5))
    for ax, values, heading in zip(axes, [raw, stable], ["Raw", "2 consecutive polls"]):
        matrix = confusion_matrix(truth, values, labels=[0, 1])
        ax.imshow(matrix, cmap="Blues")
        ax.set_title(heading); ax.set_xlabel("Predicted"); ax.set_ylabel("Manifest label")
        for (i, j), n in np.ndenumerate(matrix): ax.text(j, i, str(n), ha="center", va="center")
    fig.suptitle(title); fig.tight_layout(); fig.savefig(path, dpi=140); plt.close(fig)

def summarize(data_dir, output_dir, root):
    os.makedirs(output_dir, exist_ok=True)
    features = load_features(root)
    paths = sorted(glob.glob(os.path.join(data_dir, "manifest_*.json")))
    if not paths: raise ValueError("no manifests found in %s" % data_dir)
    protocol_categories: Optional[List[str]] = None
    raw_path = os.path.join(root, "data/raw/kaggle_ddos.csv")
    if os.path.isfile(raw_path):
        protocol_categories = sorted(pd.read_csv(raw_path, usecols=["Protocol"])["Protocol"].dropna().astype(str).unique().tolist())
    frames, truths, runs = [], [], []
    nan_counts = {c: 0 for c in KBPS}
    for manifest_path in paths:
        run_id = os.path.basename(manifest_path)[len("manifest_"):-5]
        manifest = load_manifest(run_id, data_dir)
        csv_path = os.path.join(data_dir, run_id + ".csv")
        if not os.path.isfile(csv_path): raise ValueError("CSV missing for " + run_id)
        raw = pd.read_csv(csv_path)
        y = label_frame(raw, manifest).to_numpy(dtype=int)
        for c in KBPS:
            if c in raw: nan_counts[c] += int(pd.to_numeric(raw[c], errors="coerce").isna().sum())
        prepared = preprocess_frame(raw, protocol_categories=protocol_categories)
        for c in features:
            if c not in prepared: raise ValueError("%s lacks feature %s" % (run_id, c))
        extra = [c for c in ["timestamp", "datapath_id", "src_ip", "dst_ip"] if c in raw]
        frames.append(prepared[features].copy().join(raw[extra]))
        truths.append(y)
        runs.append((run_id, str(manifest.get("attack_type", "unknown"))))
    y_all = np.concatenate(truths)
    input_display = os.path.relpath(os.path.abspath(data_dir), root)
    lines = ["# Phase 1.5 live validation summary", "", "Input: %s" % input_display, "Runs: %d | rows: %d | manifest-positive rows: %d" % (len(runs), len(y_all), int(y_all.sum())), "", "## Preprocessing", "", "Uses scripts/preprocess_kaggle.py: sorted full-Kaggle Protocol categories map ICMP=0, TCP=1, UDP=2; unknown live OTHER maps to -1; missing values are filled with 0; no scaler is fitted or applied. The 18-feature input order is pktcount, bytecount, dur, dur_nsec, tot_dur, flows, packetins, pktperflow, byteperflow, pktrate, Pairflow, Protocol, port_no, tx_bytes, rx_bytes, tx_kbps, rx_kbps, tot_kbps. The 16-feature model uses its metadata order and omits Protocol and port_no. tot_dur is passed unchanged in nanoseconds. Collector label is ignored; labels come from manifests. NaN counts before fill: %s" % nan_counts, ""]
    live = pd.concat([f[features] for f in frames], ignore_index=True)
    test_path = os.path.join(root, "data/processed/kaggle/test.csv")
    skewed = []
    kaggle_nan_counts = {c: 0 for c in KBPS}
    comparison_source = "full deduplicated Kaggle dataset"
    if os.path.isfile(raw_path):
        kaggle_raw = pd.read_csv(raw_path)
        kaggle_raw.drop_duplicates(inplace=True)
        for c in KBPS:
            if c in kaggle_raw: kaggle_nan_counts[c] = int(pd.to_numeric(kaggle_raw[c], errors="coerce").isna().sum())
        test = preprocess_frame(kaggle_raw, protocol_categories=protocol_categories)
        test.drop(columns=["switch", "src", "dst", "dt"], inplace=True, errors="ignore")
    elif os.path.isfile(test_path):
        test = preprocess_frame(pd.read_csv(test_path), protocol_categories=protocol_categories)
        comparison_source = "Kaggle held-out test split"
    else:
        test = None
    if test is not None:
        lines += ["## Distribution comparison: live vs %s" % comparison_source, "", "| Feature | Live mean | Live median | Live p95 | Kaggle mean | Kaggle median | Kaggle p95 | Median ratio | >5x |", "|---|---:|---:|---:|---:|---:|---:|---:|:---:|"]
        for c in features:
            a = pd.to_numeric(live[c], errors="coerce").dropna(); b = pd.to_numeric(test[c], errors="coerce").dropna()
            if a.empty or b.empty: continue
            am, bm = float(a.median()), float(b.median())
            if am == 0 and bm == 0:
                ratio_label, is_skewed = "n/a (both medians zero)", False
            elif am == 0:
                ratio_label, is_skewed = "n/a (live median zero)", True
            elif bm == 0:
                ratio_label, is_skewed = "n/a (Kaggle median zero)", True
            else:
                ratio = max(abs(am), abs(bm)) / min(abs(am), abs(bm))
                ratio_label, is_skewed = "%.3gx" % ratio, ratio > 5
            if is_skewed: skewed.append((c, ratio_label))
            lines.append("| %s | %.5g | %.5g | %.5g | %.5g | %.5g | %.5g | %s | %s |" % (c, a.mean(), am, a.quantile(.95), b.mean(), bm, b.quantile(.95), ratio_label, "YES" if is_skewed else "no"))
        lines += ["", "Pairflow share=1: live %.4f; Kaggle %.4f." % (live["Pairflow"].eq(1).mean(), test["Pairflow"].eq(1).mean()), "Protocol mix (encoded values): live %s; Kaggle %s." % (live["Protocol"].value_counts(normalize=True).round(4).to_dict(), test["Protocol"].value_counts(normalize=True).round(4).to_dict()), "NaN rates before fill: live %s; Kaggle %s." % ({c: "%.6f (%d/%d)" % (nan_counts[c] / float(len(y_all)), nan_counts[c], len(y_all)) for c in KBPS}, {c: "%.6f (%d/%d)" % (kaggle_nan_counts[c] / float(len(test)), kaggle_nan_counts[c], len(test)) for c in KBPS}), "", "Median shifts over 5x: %s" % (", ".join("%s (%s)" % x for x in skewed) if skewed else "none"), ""]
    else:
        lines += ["## Distribution comparison", "", "UNAVAILABLE: raw Kaggle file and held-out split missing; comparison not fabricated.", ""]
    models = load_models(root, features)
    heldout_path = os.path.join(root, "data/processed/kaggle/test.csv")
    if os.path.isfile(heldout_path):
        heldout = preprocess_frame(pd.read_csv(heldout_path), protocol_categories=protocol_categories)
        heldout_y = heldout["label"].to_numpy(dtype=int)
        lines += ["## Saved-model Kaggle held-out reproduction", "", "The same predict() path, metadata feature order, thresholds, and preprocessed held-out dt split are used for this check.", "", "| Model | Threshold | Precision | Recall | F1 | FPR |", "|---|---:|---:|---:|---:|---:|"]
        for info in models:
            reproduced = metric(heldout_y, predict(info, heldout))
            lines.append("| %s | %.6g | %.6f | %.6f | %.6f | %.6f |" % (info["name"], info["threshold"], reproduced["precision"], reproduced["recall"], reproduced["f1"], reproduced["fpr"]))
        lines += ["", "Phase 1 references: 18-feature metadata F1=0.894 (threshold 0.861); 16-feature robust metadata f1_tuned=0.830285.", ""]
    if len(models) < 2:
        lines += ["## Model availability", "", "The 18-feature model loaded. The 16-feature fallback metadata exists, but no serialized 16-feature model was found. No substitute or retraining was used.", ""]
    metric_rows = []
    for info in models:
        raw_parts, stable_parts = [], []
        for frame, y, (run_id, attack) in zip(frames, truths, runs):
            pred = predict(info, frame); stable = smooth(frame, pred)
            raw_parts.append(pred); stable_parts.append(stable)
            for mode, values in [("raw", pred), ("2-poll", stable)]:
                metric_rows.append(dict(model=info["name"], run_id=run_id, attack=attack, mode=mode, **metric(y, values)))
        raw, stable = np.concatenate(raw_parts), np.concatenate(stable_parts)
        lines += ["## %s" % info["name"], "", "Artifact: %s | threshold %.6g | features %d" % (os.path.relpath(info["path"], root), info["threshold"], len(info["features"])), "", "| Scope | Mode | Precision | Recall | F1 | FPR |", "|---|---|---:|---:|---:|---:|"]
        for mode, pred in [("raw", raw), ("2-poll", stable)]:
            m = metric(y_all, pred)
            lines.append("| Overall | %s | %.4f | %.4f | %.4f | %.4f |" % (mode, m["precision"], m["recall"], m["f1"], m["fpr"]))
            for attack in sorted(set(a for _, a in runs)):
                values = [r for r in metric_rows if r["model"] == info["name"] and r["attack"] == attack and r["mode"] == mode]
                if values:
                    lines.append("| %s per-run range | %s | %.3f–%.3f | %.3f–%.3f | %.3f–%.3f | %.3f–%.3f |" % (attack, mode, min(r["precision"] for r in values), max(r["precision"] for r in values), min(r["recall"] for r in values), max(r["recall"] for r in values), min(r["f1"] for r in values), max(r["f1"] for r in values), min(r["fpr"] for r in values), max(r["fpr"] for r in values)))
        lines += ["", "### Per-run metrics", "", "| Run | Attack | Mode | Precision | Recall | F1 | FPR |", "|---|---|---|---:|---:|---:|---:|"]
        for r in metric_rows:
            if r["model"] == info["name"]: lines.append("| %s | %s | %s | %.4f | %.4f | %.4f | %.4f |" % (r["run_id"], r["attack"], r["mode"], r["precision"], r["recall"], r["f1"], r["fpr"]))
        plot_confusions(os.path.join(output_dir, "confusion_matrix_%s.png" % ("18feat" if len(info["features"]) == 18 else "16feat")), info["name"], y_all, raw, stable)
        lines.append("")
    if metric_rows:
        poor = any(r["f1"] < .70 for r in metric_rows)
        lines += ["## Decision", "", "Observed transfer is %s (poor means an evaluated run/mode has F1 below 0.70)." % ("poor" if poor else "not classified as poor"), "Features with median shift over 5x: %s." % (", ".join(x[0] for x in skewed) if skewed else "none observed in the available comparison"), ""]
        if len(models) < 2: lines.append("The decision is incomplete until the missing 16-feature model artifact is restored.")
    summary = os.path.join(output_dir, "live_summary.md")
    while lines and not lines[-1]: lines.pop()
    with open(summary, "w", encoding="utf-8") as f: f.write(chr(10).join(lines) + chr(10))
    print("Wrote %s" % summary)
    print("Runs=%d rows=%d models_scored=%d nan_kbps=%s" % (len(runs), len(y_all), len(models), nan_counts))
    return 2 if len(models) < 2 else 0

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", default="data/real_mininet")
    parser.add_argument("--output-dir", default="artifacts/live")
    args = parser.parse_args()
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    data_dir = args.data_dir if os.path.isabs(args.data_dir) else os.path.join(root, args.data_dir)
    output_dir = args.output_dir if os.path.isabs(args.output_dir) else os.path.join(root, args.output_dir)
    try: return summarize(data_dir, output_dir, root)
    except Exception as exc:
        print("VALIDATION ERROR: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        return 1

if __name__ == "__main__": raise SystemExit(main())
