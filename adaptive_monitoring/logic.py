"""Pure policy and scoring logic for adaptive SDN monitoring (Python 3.9)."""
import csv
import random
import re
from typing import Any, Dict, List, Optional, Tuple

_IPERF_SUMMARY_RE = re.compile(
    r"([0-9]+(?:\.[0-9]+)?)\s+([KMG]?Bytes)\s+"
    r"([0-9]+(?:\.[0-9]+)?)\s+([KMG]?bits/sec)\s+"
    r"(?:[0-9]+(?:\.[0-9]+)?\s+ms\s+)?"
    r"([0-9]+)/([0-9]+)\s+\(([0-9]+(?:\.[0-9]+)?)%\)\s+(receiver|sender)"
)

MIN_INTERVAL_SEC = 0.25
MAX_INTERVAL_SEC = 2.0
CONGESTION_THRESHOLD = 0.80
CONGESTION_THRESHOLDS = (0.60, 0.80)
CORE_PATTERNS = ("stable", "burst", "ramp")
EXTENDED_PATTERNS = ("random_mix",)
ALL_PATTERNS = CORE_PATTERNS + EXTENDED_PATTERNS


def _build_random_mix_streams(
    max_end: float,
    scale: float,
    seed: Optional[int] = 42,
    duration_sec: float = 30.0,
) -> List[Dict[str, Any]]:
    """Generate a duration-aware randomized mixture of fixed, burst, and ramp traffic phases.

    Crosses >80% (8 Mbps) multiple distinct times and >60% (6 Mbps) even more often,
    separating congested phases with calm fixed stretches so polling relaxes and re-triggers.
    """
    base_seed = 42 if seed is None else int(seed)
    dur_int = int(round(duration_sec))
    rng = random.Random(base_seed * 10007 + dur_int)

    # Multiple >80% events interleaved with calm fixed windows and moderate (>60%) events
    congested_specs = [
        ("burst_high", [round(rng.uniform(8.7, 9.7), 2)]),
        (
            "ramp_high",
            [
                round(rng.uniform(3.0, 3.8), 2),
                round(rng.uniform(6.4, 7.1), 2),
                round(rng.uniform(8.8, 9.7), 2),
            ],
        ),
        ("burst_mod", [round(rng.uniform(6.7, 7.4), 2)]),
        ("burst_high2", [round(rng.uniform(8.6, 9.6), 2)]),
    ]
    if dur_int >= 50:
        congested_specs.append(
            (
                "ramp_mod_high",
                [
                    round(rng.uniform(5.0, 5.7), 2),
                    round(rng.uniform(8.6, 9.5), 2),
                ],
            )
        )
    rng.shuffle(congested_specs)

    # Interleave random calm fixed segments before, between, and after congested episodes
    phases: List[Tuple[str, float, List[float]]] = []
    phases.append(("fix_calm", round(rng.uniform(4.0, 6.0), 2), [round(rng.uniform(2.2, 3.6), 2)]))
    for idx, (cname, crates) in enumerate(congested_specs):
        base_w = 7.5 if len(crates) == 3 else (6.0 if len(crates) == 2 else rng.uniform(4.5, 6.5))
        phases.append((cname, round(base_w, 2), crates))
        if idx < len(congested_specs) - 1:
            phases.append(("fix_low", round(rng.uniform(4.0, 6.0), 2), [round(rng.uniform(2.4, 4.6), 2)]))
    phases.append(("fix_end", round(rng.uniform(4.0, 6.0), 2), [round(rng.uniform(2.0, 3.5), 2)]))

    # Build exact integer-second durations summing to int(max_end) so iperf3 segments never overlap
    total_sec = max(10, int(round(max_end)))
    n_segs = sum(len(p[2]) for p in phases)
    raw_seg_weights: List[Tuple[str, float, float]] = []
    for pname, pw, rates10 in phases:
        sw = pw / float(len(rates10))
        for r10 in rates10:
            raw_seg_weights.append((pname, sw, r10))

    sum_w = sum(x[1] for x in raw_seg_weights)
    seg_lens = [max(1, int(round((sw / sum_w) * total_sec))) for _, sw, _ in raw_seg_weights]
    diff = total_sec - sum(seg_lens)
    i = len(seg_lens) - 1
    while diff != 0 and n_segs > 0:
        if diff > 0:
            seg_lens[i] += 1
            diff -= 1
        elif seg_lens[i] > 1:
            seg_lens[i] -= 1
            diff += 1
        i = (i - 1) % len(seg_lens)

    out: List[Dict[str, Any]] = []
    cursor = 0
    for seg_idx, ((pname, _, rate10), slen) in enumerate(zip(raw_seg_weights, seg_lens)):
        out.append({
            "host": "h1",
            "port": 5201 + (seg_idx % 4),
            "start_sec": float(cursor),
            "end_sec": float(cursor + slen),
            "rate_mbps": round(rate10 * scale, 3),
            "role": f"mix_{pname}",
        })
        cursor += slen

    return out


def pattern_streams(
    pattern: str,
    duration_sec: float = 30.0,
    capacity_mbps: float = 10.0,
    burst_duration: Optional[int] = None,
    seed: Optional[int] = 42,
) -> List[Dict[str, Any]]:
    """Return scheduled traffic stream dicts (host, port, start_sec, end_sec, rate_mbps, role).

    Streams scale linearly with ``capacity_mbps / 10.0`` and fit within ``duration_sec - 1``.
    Overlapping streams on distinct ports sum on bottleneck ``s2-eth2``.
    """
    if pattern not in ALL_PATTERNS:
        raise ValueError("unknown traffic pattern: %s" % pattern)

    cap = float(capacity_mbps)
    scale = cap / 10.0
    max_end = max(2.0, float(duration_sec) - 1.0)

    def _s(rate10: float) -> float:
        return round(rate10 * scale, 3)

    if pattern == "stable":
        return [{"host": "h1", "port": 5201, "start_sec": 0.0, "end_sec": max_end, "rate_mbps": _s(3.0), "role": "baseline"}]

    if pattern == "burst":
        if duration_sec <= 30:
            burst_start, burst_len = 10.0, 8.0
        elif duration_sec <= 45:
            burst_start, burst_len = 15.0, 8.0
        else:
            burst_start, burst_len = 20.0, 10.0
        if burst_duration is not None:
            burst_len = float(max(2, min(int(duration_sec) - 2, int(burst_duration))))
        b_end = min(max_end, burst_start + burst_len)
        return [
            {"host": "h1", "port": 5201, "start_sec": 0.0, "end_sec": max_end, "rate_mbps": _s(3.0), "role": "baseline"},
            {"host": "h1", "port": 5203, "start_sec": burst_start, "end_sec": b_end, "rate_mbps": _s(7.0), "role": "burst"},
        ]

    if pattern == "ramp":
        if duration_sec <= 30:
            t1, t2 = 10.0, 20.0
        elif duration_sec <= 45:
            t1, t2 = 15.0, 30.0
        else:
            t1, t2 = 20.0, 40.0
        return [
            {"host": "h1", "port": 5201, "start_sec": 0.0, "end_sec": max_end, "rate_mbps": _s(2.0), "role": "baseline"},
            {"host": "h1", "port": 5202, "start_sec": t1, "end_sec": max_end, "rate_mbps": _s(4.0), "role": "ramp_stage2"},
            {"host": "h1", "port": 5203, "start_sec": t2, "end_sec": max_end, "rate_mbps": _s(3.0), "role": "ramp_stage3"},
        ]

    return _build_random_mix_streams(max_end=max_end, scale=scale, seed=seed, duration_sec=duration_sec)


def pattern_rate_at(
    pattern: str,
    elapsed_sec: float,
    duration_sec: float = 30.0,
    capacity_mbps: float = 10.0,
    burst_duration: Optional[int] = None,
    seed: Optional[int] = 42,
) -> float:
    """Return total offered load (Mbps) at ``elapsed_sec`` for ``pattern``."""
    streams = pattern_streams(
        pattern,
        duration_sec=duration_sec,
        capacity_mbps=capacity_mbps,
        burst_duration=burst_duration,
        seed=seed,
    )
    return round(sum(s["rate_mbps"] for s in streams if s["start_sec"] <= elapsed_sec < s["end_sec"]), 3)


def scheduled_episodes(
    pattern: str,
    run_start_ts: float = 0.0,
    capacity_mbps: float = 10.0,
    threshold: float = CONGESTION_THRESHOLD,
    duration_sec: float = 30.0,
    burst_duration: Optional[int] = None,
    seed: Optional[int] = 42,
) -> List[Tuple[float, float, float]]:
    """Return congestion episodes as ``[(start_ts, end_ts, peak_mbps), ...]`` where offered load >= threshold."""
    limit = float(threshold) * float(capacity_mbps)
    streams = pattern_streams(
        pattern,
        duration_sec=duration_sec,
        capacity_mbps=capacity_mbps,
        burst_duration=burst_duration,
        seed=seed,
    )
    boundaries = sorted({0.0, max(1.0, duration_sec - 1.0)} | {s["start_sec"] for s in streams} | {s["end_sec"] for s in streams})
    episodes: List[Tuple[float, float, float]] = []
    cur_start: Optional[float] = None
    cur_peak = 0.0

    for idx in range(len(boundaries) - 1):
        t0, t1 = boundaries[idx], boundaries[idx + 1]
        if t1 <= t0:
            continue
        mid = 0.5 * (t0 + t1)
        load = sum(s["rate_mbps"] for s in streams if s["start_sec"] <= mid < s["end_sec"])
        if load + 1e-9 >= limit:
            if cur_start is None:
                cur_start = run_start_ts + t0
                cur_peak = load
            else:
                cur_peak = max(cur_peak, load)
        else:
            if cur_start is not None:
                episodes.append((round(cur_start, 3), round(run_start_ts + t0, 3), round(cur_peak, 3)))
                cur_start = None
                cur_peak = 0.0

    if cur_start is not None:
        episodes.append((round(cur_start, 3), round(run_start_ts + boundaries[-1], 3), round(cur_peak, 3)))
    return episodes


def scheduled_onset(
    pattern: str,
    run_start_ts: float,
    capacity_mbps: float = 10.0,
    threshold: float = CONGESTION_THRESHOLD,
    seed: Optional[int] = 42,
) -> Optional[float]:
    """Return scheduled time when offered load first reaches congestion threshold."""
    limit = float(threshold) * float(capacity_mbps)
    if pattern == "stable":
        return None
    if pattern == "burst":
        # Background is 3 Mbps; the additional 7 Mbps begins at t=20 in the reference 60s model.
        return run_start_ts + 20.0 if (3.0 + 7.0) * (capacity_mbps / 10.0) >= limit else None
    if pattern == "ramp":
        # Linear schedule: 1 to 10 Mbps over 40 seconds.
        low = 1.0 * (capacity_mbps / 10.0)
        high = 10.0 * (capacity_mbps / 10.0)
        if limit <= low:
            return run_start_ts
        if limit > high:
            return None
        return run_start_ts + ((limit - low) / (high - low)) * 40.0
    if pattern in EXTENDED_PATTERNS:
        eps = scheduled_episodes(
            pattern,
            run_start_ts=run_start_ts,
            capacity_mbps=capacity_mbps,
            threshold=threshold,
            seed=seed,
        )
        return eps[0][0] if eps else None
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


def detection_state(
    utilization: float,
    already_detected: bool,
    threshold: float = CONGESTION_THRESHOLD,
) -> bool:
    """Latch the first >= threshold poll as the detection for a run."""
    return already_detected or is_congested(utilization, threshold=threshold)


def extract_sampler_episodes(
    sampler_rows: List[Dict[str, float]],
    threshold: float = CONGESTION_THRESHOLD,
    merge_gap_sec: float = 0.6,
    min_duration_sec: float = 0.5,
) -> List[Tuple[float, float]]:
    """Extract contiguous ground-truth congestion episodes [(t_start, t_end), ...] from 100ms sampler."""
    raw: List[Tuple[float, float]] = []
    start: Optional[float] = None
    last_hit: Optional[float] = None

    for row in sampler_rows:
        t = float(row.get("elapsed_sec", 0.0))
        u = float(row.get("utilization_100ms", row.get("utilization", 0.0)))
        if u >= threshold:
            if start is None:
                start = t
                last_hit = t
            elif last_hit is not None and (t - last_hit) <= merge_gap_sec:
                last_hit = t
            else:
                if (last_hit - start) >= min_duration_sec:
                    raw.append((round(start, 3), round(last_hit, 3)))
                start = t
                last_hit = t

    if start is not None and last_hit is not None and (last_hit - start) >= min_duration_sec:
        raw.append((round(start, 3), round(last_hit, 3)))

    merged: List[Tuple[float, float]] = []
    for s0, e0 in raw:
        if merged and (s0 - merged[-1][1]) <= merge_gap_sec:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e0))
        else:
            merged.append((s0, e0))
    return merged


def evaluate_threshold_metrics(
    ctrl_rows: List[Dict[str, float]],
    sampler_rows: List[Dict[str, float]],
    threshold: float = CONGESTION_THRESHOLD,
    grace_sec: float = 2.0,
) -> Dict[str, Any]:
    """Evaluate controller detections against physical sampler episodes for a threshold (e.g. 0.60 or 0.80)."""
    episodes = extract_sampler_episodes(sampler_rows, threshold=threshold)
    ep_latencies: List[float] = []
    detected_flags: List[bool] = []

    for s0, e0 in episodes:
        det_t: Optional[float] = None
        for row in ctrl_rows:
            t = float(row.get("elapsed_sec", 0.0))
            u = float(row.get("utilization", 0.0))
            if s0 <= t <= (e0 + grace_sec) and u >= threshold:
                det_t = t
                break
        if det_t is not None:
            ep_latencies.append(round(max(0.0, det_t - s0), 3))
            detected_flags.append(True)
        else:
            detected_flags.append(False)

    alert_times = [float(r.get("elapsed_sec", 0.0)) for r in ctrl_rows if float(r.get("utilization", 0.0)) >= threshold]
    false_alerts = 0
    for at in alert_times:
        in_ep = any((s0 - 0.5) <= at <= (e0 + grace_sec) for s0, e0 in episodes)
        if not in_ep:
            false_alerts += 1

    ep_total = len(episodes)
    ep_det = sum(1 for x in detected_flags if x)
    recall_pct = round(100.0 * ep_det / ep_total, 1) if ep_total > 0 else None
    mean_lat = round(sum(ep_latencies) / len(ep_latencies), 3) if ep_latencies else None
    first_lat = ep_latencies[0] if ep_latencies else None

    return {
        "threshold": threshold,
        "episodes_total": ep_total,
        "episodes_detected": ep_det,
        "episode_recall_pct": recall_pct,
        "first_onset_sec": episodes[0][0] if episodes else None,
        "first_latency_sec": first_lat,
        "mean_latency_sec": mean_lat,
        "alert_polls": len(alert_times),
        "false_alerts": false_alerts,
    }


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
