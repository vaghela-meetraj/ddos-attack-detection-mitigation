"""Pure policy and scoring logic for adaptive SDN monitoring (Python 3.9)."""
import csv
import re
from typing import Dict, List, Optional, Tuple

_IPERF_SUMMARY_RE = re.compile(
    r"([0-9]+(?:\.[0-9]+)?)\s+([KMG]?Bytes)\s+"
    r"([0-9]+(?:\.[0-9]+)?)\s+([KMG]?bits/sec)\s+"
    r"(?:[0-9]+(?:\.[0-9]+)?\s+ms\s+)?"
    r"([0-9]+)/([0-9]+)\s+\(([0-9]+(?:\.[0-9]+)?)%\)\s+(receiver|sender)"
)

MIN_INTERVAL_SEC = 0.25
MAX_INTERVAL_SEC = 2.0
CONGESTION_THRESHOLD = 0.80


def scheduled_onset(pattern: str, run_start_ts: float, capacity_mbps: float = 10.0) -> Optional[float]:
    """Return scheduled time when offered load first reaches 80% capacity."""
    limit = 0.80 * capacity_mbps
    if pattern == "stable":
        return None
    if pattern == "burst":
        # Background is 3 Mbps; the additional 7 Mbps begins at t=20.
        return run_start_ts + 20.0 if 3.0 + 7.0 >= limit else None
    if pattern == "ramp":
        # Linear schedule: 1 to 10 Mbps over 40 seconds.
        if limit <= 1.0:
            return run_start_ts
        if limit > 10.0:
            return None
        return run_start_ts + ((limit - 1.0) / 9.0) * 40.0
    raise ValueError("unknown traffic pattern: %s" % pattern)


def detection_latency(onset_ts: Optional[float], detected_ts: Optional[float]) -> Optional[float]:
    """Return latency for a valid detection, else None for no onset or a miss."""
    if onset_ts is None or detected_ts is None:
        return None
    return detected_ts - onset_ts


def is_congested(utilization: float, threshold: float = CONGESTION_THRESHOLD) -> bool:
    """Test a measured utilization fraction against a threshold."""
    return utilization >= threshold


def fixed_interval(interval_sec: float) -> float:
    """Validate and return a fixed polling interval."""
    if interval_sec <= 0:
        raise ValueError("fixed interval must be positive")
    return interval_sec


def threshold_interval(
    utilization: float,
    current_interval: float,
    below_count: int,
    fast_interval: float = 0.5,
    slow_interval: float = 2.0,
) -> Tuple[float, int]:
    """Threshold policy with 60% accelerate and 3 polls below 50% to relax."""
    if utilization >= 0.60:
        return fast_interval, 0
    if utilization < 0.50:
        below_count += 1
        if below_count >= 3:
            return slow_interval, 0
        return current_interval, below_count
    return current_interval, 0


def adaptive_interval(
    utilization: float,
    previous_ewma: Optional[float],
    elapsed_sec: float,
    alpha: float = 0.5,
    a: float = 0.5,
    b: float = 0.25,
    c: float = 0.25,
    min_interval: float = MIN_INTERVAL_SEC,
    max_interval: float = MAX_INTERVAL_SEC,
) -> Tuple[float, float, float]:
    """Compute bounded next interval and return (interval, ewma, score).

    Utilization and slopes are clipped to [0, 1]. Slope is normalized against
    a full utilization change per second. EWMA uses the configured alpha.
    """
    util = min(1.0, max(0.0, utilization))
    ewma = util if previous_ewma is None else alpha * util + (1.0 - alpha) * previous_ewma
    slope = 0.0 if previous_ewma is None else (ewma - previous_ewma) / max(0.001, elapsed_sec)
    abs_slope = min(1.0, abs(slope))
    positive_slope = min(1.0, max(0.0, slope))
    score = min(1.0, a * ewma + b * abs_slope + c * positive_slope)
    interval = min(max_interval, max(min_interval, max_interval * (1.0 - score)))
    return interval, ewma, score


def detection_state(utilization: float, already_detected: bool) -> bool:
    """Latch the first >=80% poll as the detection for a run."""
    return already_detected or is_congested(utilization)


def overhead_snapshot(requests: Dict[str, int], replies: Dict[str, int]) -> Dict[str, object]:
    """Return per-switch and total request/reply counts for a run."""
    switches = sorted(set(requests) | set(replies))
    per_switch = {
        switch: {"requests": requests.get(switch, 0), "replies": replies.get(switch, 0)}
        for switch in switches
    }
    return {
        "per_switch": per_switch,
        "total_requests": sum(requests.values()),
        "total_replies": sum(replies.values()),
    }


def _size_to_bytes(value: float, unit: str) -> float:
    scale = {"Bytes": 1.0, "KBytes": 1024.0, "MBytes": 1024.0 ** 2, "GBytes": 1024.0 ** 3}
    return value * scale.get(unit, 1.0)


def _rate_to_mbps(value: float, unit: str) -> float:
    scale = {"bits/sec": 1e-6, "Kbits/sec": 1e-3, "Mbits/sec": 1.0, "Gbits/sec": 1e3}
    return value * scale.get(unit, 1.0)


def parse_iperf_udp_log(content: str) -> Dict[str, Optional[float]]:
    """Parse sender/receiver summary metrics from an iperf3 UDP client log."""
    sender: Optional[Dict[str, Optional[float]]] = None
    receiver: Optional[Dict[str, Optional[float]]] = None
    for line in content.splitlines():
        match = _IPERF_SUMMARY_RE.search(line)
        if not match:
            continue
        t_val, t_unit, r_val, r_unit, lost_s, tot_s, loss_s, role = match.groups()
        lost = int(lost_s)
        total = int(tot_s)
        parsed = {
            "transfer_bytes": _size_to_bytes(float(t_val), t_unit),
            "bitrate_mbps": _rate_to_mbps(float(r_val), r_unit),
            "lost": float(lost),
            "total": float(total),
            "loss_pct": (100.0 * lost / total) if total > 0 else float(loss_s),
        }
        if role == "receiver":
            receiver = parsed
        else:
            sender = parsed

    if receiver is not None and (receiver["total"] or 0.0) > 0.0:
        return {
            "transfer_bytes": receiver["transfer_bytes"],
            "bitrate_mbps": receiver["bitrate_mbps"],
            "lost": receiver["lost"],
            "total": receiver["total"],
            "loss_pct": receiver["loss_pct"],
            "receiver_valid": 1.0,
        }
    if sender is not None:
        return {
            "transfer_bytes": sender["transfer_bytes"],
            "bitrate_mbps": sender["bitrate_mbps"],
            "lost": 0.0,
            "total": 0.0,
            "loss_pct": None,
            "receiver_valid": 0.0,
        }
    return {
        "transfer_bytes": None,
        "bitrate_mbps": None,
        "lost": None,
        "total": None,
        "loss_pct": None,
        "receiver_valid": 0.0,
    }


def aggregate_iperf_logs(log_contents: List[str], duration_sec: float) -> Dict[str, Optional[float]]:
    """Aggregate delivered throughput (Mbps) and UDP loss (%) across iperf3 logs."""
    total_bytes = 0.0
    has_bytes = False
    total_lost = 0.0
    total_pkts = 0.0
    for text in log_contents:
        if not text:
            continue
        parsed = parse_iperf_udp_log(text)
        if parsed["transfer_bytes"] is not None:
            total_bytes += float(parsed["transfer_bytes"])
            has_bytes = True
        if parsed["receiver_valid"] == 1.0 and parsed["total"]:
            total_lost += float(parsed["lost"] or 0.0)
            total_pkts += float(parsed["total"] or 0.0)

    throughput_mbps: Optional[float] = None
    if has_bytes and duration_sec > 0:
        throughput_mbps = round((total_bytes * 8.0) / float(duration_sec) / 1_000_000.0, 4)
    loss_pct: Optional[float] = None
    if total_pkts > 0:
        loss_pct = round(100.0 * total_lost / total_pkts, 3)
    return {"throughput_mbps": throughput_mbps, "iperf_loss_pct": loss_pct}


def compute_sampler_throughput_mbps(sampler_csv_path: str) -> Optional[float]:
    """Compute average bottleneck TX throughput (Mbps) from sampler_100ms.csv."""
    try:
        rows: List[Tuple[float, int]] = []
        with open(sampler_csv_path, "r", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                rows.append((float(row["elapsed_sec"]), int(float(row["tx_bytes"]))))
        if len(rows) < 2:
            return None
        dt = rows[-1][0] - rows[0][0]
        dbytes = rows[-1][1] - rows[0][1]
        if dt <= 0 or dbytes < 0:
            return None
        return round((dbytes * 8.0) / dt / 1_000_000.0, 4)
    except Exception:
        return None
