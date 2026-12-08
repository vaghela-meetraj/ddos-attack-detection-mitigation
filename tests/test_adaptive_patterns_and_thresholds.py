"""Unit tests for core + random_mix adaptive monitoring patterns and 6/8 Mbps threshold evaluation."""
import unittest

from adaptive_monitoring.logic import (
    ALL_PATTERNS,
    CONGESTION_THRESHOLDS,
    evaluate_threshold_metrics,
    pattern_rate_at,
    pattern_streams,
    scheduled_episodes,
    scheduled_onset,
)


class TestExtendedAdaptivePatterns(unittest.TestCase):
    """Validate 4 patterns (stable, burst, ramp, random_mix) and 6 vs 8 Mbps thresholds."""

    def test_all_patterns_have_valid_streams(self) -> None:
        self.assertEqual(ALL_PATTERNS, ("stable", "burst", "ramp", "random_mix"))
        for pat in ALL_PATTERNS:
            streams = pattern_streams(pat, duration_sec=30.0, capacity_mbps=10.0)
            self.assertTrue(len(streams) >= 1, msg=f"No streams for {pat}")
            for s in streams:
                self.assertEqual(s["host"], "h1")
                self.assertGreaterEqual(s["port"], 5201)
                self.assertGreater(s["rate_mbps"], 0.0)
                self.assertGreater(s["end_sec"], s["start_sec"])

    def test_random_mix_combines_fixed_burst_and_ramp_and_respects_seed(self) -> None:
        s42_30a = pattern_streams("random_mix", duration_sec=30.0, capacity_mbps=10.0, seed=42)
        s42_30b = pattern_streams("random_mix", duration_sec=30.0, capacity_mbps=10.0, seed=42)
        s99_30 = pattern_streams("random_mix", duration_sec=30.0, capacity_mbps=10.0, seed=99)
        s42_60 = pattern_streams("random_mix", duration_sec=60.0, capacity_mbps=10.0, seed=42)

        self.assertEqual(s42_30a, s42_30b)
        self.assertNotEqual(s42_30a, s99_30)
        # Different durations yield different schedules
        self.assertNotEqual([s["role"] for s in s42_30a], [s["role"] for s in s42_60])

        roles_60 = {s["role"] for s in s42_60}
        self.assertTrue(any("mix_fix" in r for r in roles_60))
        self.assertTrue(any("mix_burst" in r for r in roles_60))
        self.assertTrue(any("mix_ramp" in r for r in roles_60))
        self.assertGreater(pattern_rate_at("random_mix", 1.0, duration_sec=60.0, seed=42), 0.0)

        # At 60s, goes above 80% multiple distinct times (at least 3) and 60% even more
        eps_6m = scheduled_episodes("random_mix", duration_sec=60.0, threshold=CONGESTION_THRESHOLDS[0], seed=42)
        eps_8m = scheduled_episodes("random_mix", duration_sec=60.0, threshold=CONGESTION_THRESHOLDS[1], seed=42)
        self.assertGreaterEqual(len(eps_6m), len(eps_8m))
        self.assertGreaterEqual(len(eps_8m), 3)
        self.assertIsNotNone(scheduled_onset("random_mix", 0.0, threshold=0.60, seed=42))
        self.assertIsNotNone(scheduled_onset("random_mix", 0.0, threshold=0.80, seed=42))

    def test_evaluate_threshold_metrics_multi_episode(self) -> None:
        sampler_rows = []
        for i in range(60):
            t = round(i * 0.5, 2)
            u = 0.70 if 6.0 <= t < 12.0 else (0.90 if 18.0 <= t < 24.0 else 0.50)
            sampler_rows.append({"elapsed_sec": t, "utilization_100ms": u})

        ctrl_rows = []
        for t in range(30):
            u = 0.70 if 6 <= t < 12 else (0.90 if 18 <= t < 24 else 0.50)
            ctrl_rows.append({"elapsed_sec": float(t), "utilization": u})

        res60 = evaluate_threshold_metrics(ctrl_rows, sampler_rows, threshold=0.60)
        res80 = evaluate_threshold_metrics(ctrl_rows, sampler_rows, threshold=0.80)
        self.assertEqual((res60["episodes_total"], res60["episodes_detected"]), (2, 2))
        self.assertEqual(res60["episode_recall_pct"], 100.0)
        self.assertEqual((res80["episodes_total"], res80["episodes_detected"]), (1, 1))
        self.assertEqual(res80["episode_recall_pct"], 100.0)
        self.assertEqual(res60["false_alerts"], 0)
        self.assertEqual(res80["false_alerts"], 0)


if __name__ == "__main__":
    unittest.main()
