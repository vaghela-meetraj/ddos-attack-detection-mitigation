#!/usr/bin/env python3
"""Inspect collector CSV structure and enforce Phase 1.5 quality checks."""
import argparse
import os
import pandas as pd
from phase15_common import load_features
KBPS = ["tx_kbps", "rx_kbps", "tot_kbps"]

def check(path, root="."):
    df = pd.read_csv(path)
    features = load_features(root)
    required = features + ["src_ip", "dst_ip"]
    missing = [c for c in required if c not in df.columns]
    print("Rows: %d" % len(df))
    print("Missing required columns: %s" % (missing or "none"))
    numeric = df.reindex(columns=[c for c in features if c != "Protocol"]).apply(pd.to_numeric, errors="coerce")
    all_zero = [c for c in numeric if numeric[c].fillna(0).eq(0).all()]
    constant = [c for c in features if c in df and df[c].nunique(dropna=False) <= 1]
    print("All-zero numeric feature columns: %s" % (all_zero or "none"))
    print("Constant feature columns: %s" % (constant or "none"))
    print("Unique values per feature:")
    for c in features:
        print("  %s: %d" % (c, df[c].nunique(dropna=True) if c in df else 0))
    failures = []
    if len(df) == 0: failures.append("CSV has no rows")
    if missing: failures.append("missing required columns")
    if "Pairflow" in df:
        pf = pd.to_numeric(df["Pairflow"], errors="coerce")
        print("Pairflow share of 1s: %.4f" % float(pf.eq(1).mean()))
        if not pf.eq(1).any(): failures.append("Pairflow has no 1 values")
    else:
        print("Pairflow share of 1s: unavailable")
    if "flows" in df and pd.to_numeric(df["flows"], errors="coerce").nunique(dropna=True) <= 1:
        failures.append("flows has no variation")
    switch_col = "datapath_id" if "datapath_id" in df else "switch" if "switch" in df else None
    print("Rows per switch: %s" % (df[switch_col].value_counts(dropna=False).to_dict() if switch_col else "switch column unavailable"))
    for c in features:
        if c not in df: continue
        missing_mask = df[c].isna() | df[c].astype(str).str.strip().eq("")
        share = float(missing_mask.mean())
        print("Missing share %s: %.4f" % (c, share))
        if c not in KBPS and share > 0: failures.append("missing values in non-kbps feature %s" % c)
        if c in KBPS and share >= .10: failures.append("missing share for %s is not below 10%%" % c)
    if failures:
        print("FAIL")
        for reason in failures: print("  - %s" % reason)
        return False
    print("PASS")
    return True

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("csv")
    args = parser.parse_args()
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    return 0 if check(args.csv, root) else 1

if __name__ == "__main__": raise SystemExit(main())
