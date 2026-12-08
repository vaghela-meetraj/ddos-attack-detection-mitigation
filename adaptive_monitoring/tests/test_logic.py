"""Unit tests for pure adaptive-monitoring policies and metric helpers."""
import pytest

from adaptive_monitoring.logic import (
    ALL_PATTERNS,
    adaptive_interval,
    aggregate_iperf_logs,
    compute_sampler_throughput_mbps,
    detection_latency,
    detection_state,
    evaluate_threshold_metrics,
    fixed_interval,
    overhead_snapshot,
    parse_iperf_udp_log,
    pattern_rate_at,
    pattern_streams,
    scheduled_episodes,
    scheduled_onset,
    threshold_interval,
)


def test_onset_times_follow_offered_load_schedule():
    assert scheduled_onset("stable", 100.0) is None
    assert scheduled_onset("burst", 100.0) == 120.0
    assert scheduled_onset("ramp", 100.0) == pytest.approx(100.0 + (7.0 / 9.0) * 40.0)


def test_detection_and_latency():
    assert detection_state(0.79, False) is False
    assert detection_state(0.80, False) is True
    assert detection_state(0.1, True) is True
    assert detection_latency(120.0, 121.0) == 1.0
    assert detection_latency(120.0, None) is None
    assert detection_latency(None, 121.0) is None
    # Sub-second latency from ground truth physical onset
    assert round(detection_latency(10.35, 11.20), 2) == 0.85


def test_fixed_interval():
    assert fixed_interval(1.0) == 1.0
    with pytest.raises(ValueError):
        fixed_interval(0.0)


def test_threshold_policy_hysteresis():
    interval, below = threshold_interval(0.60, 2.0, 0)
    assert (interval, below) == (0.5, 0)
    interval, below = threshold_interval(0.49, interval, below)
    assert (interval, below) == (0.5, 1)
    interval, below = threshold_interval(0.49, interval, below)
    assert (interval, below) == (0.5, 2)
    assert threshold_interval(0.49, interval, below) == (2.0, 0)


def test_adaptive_interval_is_bounded_and_reacts_to_rising_utilization():
    interval0, ewma0, score0 = adaptive_interval(0.0, None, 1.0)
    interval1, ewma1, score1 = adaptive_interval(0.8, ewma0, 1.0)
    assert interval0 == 2.0
    assert 0.25 <= interval1 < interval0
    assert ewma1 > ewma0
    assert score1 > score0


def test_overhead_counts_include_per_switch_and_totals():
    result = overhead_snapshot({"1": 3, "2": 4}, {"1": 2, "2": 4})
    assert result["per_switch"]["1"] == {"requests": 3, "replies": 2}
    assert result["total_requests"] == 7
    assert result["total_replies"] == 6


def test_parse_and_aggregate_iperf_udp_logs(tmp_path):
    log1 = (
        "[  7]   0.00-8.00   sec  6.68 MBytes  7.00 Mbits/sec  0.000 ms  0/5000 (0%)  sender\n"
        "[  7]   0.00-8.30   sec  6.68 MBytes  6.75 Mbits/sec  0.427 ms  50/5000 (1%)  receiver\n"
    )
    log2 = (
        "[  7]   0.00-29.00  sec  10.0 MBytes  2.89 Mbits/sec  0.000 ms  0/7500 (0%)  sender\n"
        "[  7]   0.00-29.00  sec  0.00 Bytes  0.00 bits/sec  0.000 ms  0/0 (0%)  receiver\n"
    )
    parsed1 = parse_iperf_udp_log(log1)
    assert parsed1["receiver_valid"] == 1.0
    assert parsed1["loss_pct"] == pytest.approx(1.0)
    assert parsed1["bitrate_mbps"] == pytest.approx(6.75)

    parsed2 = parse_iperf_udp_log(log2)
    assert parsed2["receiver_valid"] == 0.0
    assert parsed2["loss_pct"] is None
    assert parsed2["bitrate_mbps"] == pytest.approx(2.89)

    agg = aggregate_iperf_logs([log1, log2], duration_sec=30.0)
    assert agg["iperf_loss_pct"] == pytest.approx(1.0)
    expected_mbps = round(((6.68 + 10.0) * 1024.0 * 1024.0 * 8.0) / 30.0 / 1_000_000.0, 4)
    assert agg["throughput_mbps"] == expected_mbps

    csv_file = tmp_path / "sampler_100ms.csv"
    csv_file.write_text("elapsed_sec,tx_bytes,utilization_100ms\n0.1,1000000,0.3\n10.1,6000000,0.4\n")
    assert compute_sampler_throughput_mbps(str(csv_file)) == pytest.approx(4.0)


def test_extended_patterns_6_vs_8_mbps_episodes():
    assert ALL_PATTERNS == ("stable", "burst", "ramp", "random_mix")
    streams_a = pattern_streams("random_mix", duration_sec=30.0, capacity_mbps=10.0, seed=42)
    streams_b = pattern_streams("random_mix", duration_sec=30.0, capacity_mbps=10.0, seed=99)
    assert streams_a != streams_b
    assert any("mix_ramp" in s["role"] for s in streams_a)
    assert any("mix_burst" in s["role"] for s in streams_a)
    assert any("mix_fix" in s["role"] for s in streams_a)

    eps_6m = scheduled_episodes("random_mix", duration_sec=60.0, capacity_mbps=10.0, threshold=0.60, seed=42)
    eps_8m = scheduled_episodes("random_mix", duration_sec=60.0, capacity_mbps=10.0, threshold=0.80, seed=42)
    assert len(eps_6m) >= len(eps_8m) >= 3

    # evaluate_threshold_metrics separates 60% vs 80% on synthetic sampler & controller samples
    sampler_rows = [
        {"elapsed_sec": round(t * 0.5, 2), "utilization_100ms": 0.70 if 6.0 <= t * 0.5 < 12.0 else (0.90 if 18.0 <= t * 0.5 < 24.0 else 0.50)}
        for t in range(58)
    ]
    ctrl_rows = [
        {"elapsed_sec": float(t), "utilization": 0.70 if 6 <= t < 12 else (0.90 if 18 <= t < 24 else 0.50)}
        for t in range(29)
    ]
    m60 = evaluate_threshold_metrics(ctrl_rows, sampler_rows, threshold=0.60)
    m80 = evaluate_threshold_metrics(ctrl_rows, sampler_rows, threshold=0.80)
    assert (m60["episodes_total"], m60["episodes_detected"]) == (2, 2)
    assert (m80["episodes_total"], m80["episodes_detected"]) == (1, 1)
