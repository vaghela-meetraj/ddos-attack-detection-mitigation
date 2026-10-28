"""Pure policy and scoring logic for adaptive SDN monitoring (Python 3.9)."""
from typing import Dict, Optional, Tuple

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
    utilization: float, current_interval: float, below_count: int
) -> Tuple[float, int]:
    """Threshold policy with 60% accelerate and 3 polls below 50% to relax."""
    if utilization >= 0.60:
        return 0.5, 0
    if utilization < 0.50:
        below_count += 1
        if below_count >= 3:
            return 2.0, 0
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
    interval = min(MAX_INTERVAL_SEC, max(MIN_INTERVAL_SEC, MAX_INTERVAL_SEC * (1.0 - score)))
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
