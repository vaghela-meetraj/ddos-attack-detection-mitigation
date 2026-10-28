"""Shared schema and manifest-label helpers for Phase 1.5 gates."""
import json
import os
from typing import Any, Dict, List, Tuple

import pandas as pd

def load_features(root: str = ".") -> List[str]:
    path = os.path.join(root, "configs", "feature_schema_kaggle.json")
    with open(path, encoding="utf-8") as handle:
        schema = json.load(handle)
    return [item["name"] for item in schema["features"]]

def load_manifest(run_id: str, data_dir: str) -> Dict[str, Any]:
    path = os.path.join(data_dir, "manifest_%s.json" % run_id)
    with open(path, encoding="utf-8") as handle:
        manifest = json.load(handle)
    if manifest.get("run_id") != run_id:
        raise ValueError("manifest run_id does not match requested run")
    return manifest

def label_frame(frame: pd.DataFrame, manifest: Dict[str, Any]) -> pd.Series:
    """Derive labels only from epoch window and manifest IP lists."""
    result = pd.Series(0, index=frame.index, dtype="int8")
    start = manifest.get("attack_start_ts")
    stop = manifest.get("attack_stop_ts")
    if manifest.get("attack_type") in (None, "none") or start is None or stop is None:
        return result
    timestamps = pd.to_numeric(frame.get("timestamp", pd.Series(index=frame.index, dtype=float)), errors="coerce")
    src = frame.get("src_ip", pd.Series(index=frame.index, dtype=object)).fillna("").astype(str).str.strip()
    dst = frame.get("dst_ip", pd.Series(index=frame.index, dtype=object)).fillna("").astype(str).str.strip()
    valid_ip = src.ne("") & dst.ne("")
    in_window = timestamps.ge(float(start)) & timestamps.le(float(stop))
    attackers = set(str(item) for item in manifest.get("attacker_ips", []))
    benign = set(str(item) for item in manifest.get("benign_ips", []))
    victim = str(manifest.get("victim_ip", ""))
    hit = src.isin(attackers) | dst.isin(attackers)
    hit |= dst.eq(victim) & ~src.isin(benign)
    hit |= src.eq(victim) & ~dst.isin(benign)
    return (valid_ip & in_window & hit).astype("int8")
