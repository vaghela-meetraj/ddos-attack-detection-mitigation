"""Unit tests for pure adaptive-monitoring policies and metric helpers."""
import pytest

from adaptive_monitoring.logic import (
    adaptive_interval,
    detection_latency,
    detection_state,
    fixed_interval,
    overhead_snapshot,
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
