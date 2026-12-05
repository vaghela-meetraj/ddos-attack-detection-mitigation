"""
Unit tests for controller.ddos_detector and mitigation.flow_rules.
Python 3.9 compatible.
"""

import csv
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from controller.ddos_detector import (
    LiveDDoSDetectorApp,
    PROTOCOL_MAP,
    _extract_flow_ports,
    choose_iot_poll_interval,
    compute_ground_truth_label,
    compute_iot_urgency_signal,
)
from scripts.evaluate_iot_classification import evaluate_results_dir
from mitigation.flow_rules import (
    clear_all_blocks,
    get_active_blocks,
    install_drop_rule,
    is_ip_blocked,
    remove_drop_rule,
)


class TestMitigationFlowRules(unittest.TestCase):
    def setUp(self):
        clear_all_blocks()

    def test_install_drop_rule_mock(self):
        dp = MagicMock()
        dp.id = 1
        dp.ofproto = None
        dp.ofproto_parser = None

        res = install_drop_rule(dp, "10.0.0.11", priority=65535, idle_timeout=60)
        self.assertTrue(res)
        self.assertTrue(is_ip_blocked("10.0.0.11"))
        self.assertIn("10.0.0.11", get_active_blocks())

    def test_remove_drop_rule(self):
        dp = MagicMock()
        dp.id = 1
        dp.ofproto = None
        dp.ofproto_parser = None

        install_drop_rule(dp, "10.0.0.12")
        self.assertTrue(is_ip_blocked("10.0.0.12"))

        remove_drop_rule(dp, "10.0.0.12")
        self.assertFalse(is_ip_blocked("10.0.0.12"))

    def test_invalid_ip_handling(self):
        dp = MagicMock()
        res = install_drop_rule(dp, "")
        self.assertFalse(res)


class TestDDoSDetectorApp(unittest.TestCase):
    def setUp(self):
        clear_all_blocks()
        self.app = LiveDDoSDetectorApp()

    def test_model_loaded(self):
        self.assertIsNotNone(self.app.model)
        self.assertGreaterEqual(self.app.threshold, 0.0)

    def test_extract_feature_vector(self):
        row = {
            "pktcount": 100,
            "bytecount": 6400,
            "dur": 5,
            "dur_nsec": 0,
            "tot_dur": 5000000000.0,
            "flows": 5,
            "packetins": 2,
            "pktperflow": 20,
            "byteperflow": 1280,
            "pktrate": 10,
            "Pairflow": 1,
            "Protocol": "TCP",
            "port_no": 2,
            "tx_bytes": 1000,
            "rx_bytes": 1000,
            "tx_kbps": 10,
            "rx_kbps": 10,
            "tot_kbps": 20,
        }
        vec = self.app.extract_feature_vector(row)
        self.assertEqual(len(vec), 18)
        # Check Protocol encoding for TCP
        self.assertEqual(vec[11], PROTOCOL_MAP["TCP"])

    def test_ping_not_blocked(self):
        dp = MagicMock()
        dp.id = 1
        ping_row = {
            "pktcount": 1,
            "bytecount": 98,
            "dur": 0,
            "dur_nsec": 1000000,
            "tot_dur": 1000000.0,
            "flows": 80,
            "packetins": 0,
            "pktperflow": 1,
            "byteperflow": 98,
            "pktrate": 0,
            "Pairflow": 0,
            "Protocol": "ICMP",
            "port_no": 1,
            "tx_bytes": 0,
            "rx_bytes": 0,
            "tx_kbps": "",
            "rx_kbps": "",
            "tot_kbps": "",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.11",
        }
        self.app.inspect_and_mitigate_flows(dpid=1, rows=[ping_row], dp=dp)
        self.assertFalse(is_ip_blocked("10.0.0.1"))

    def test_server_ip_not_blocked(self):
        dp = MagicMock()
        dp.id = 1
        server_row = {
            "pktcount": 2000,
            "bytecount": 120000,
            "dur": 10,
            "dur_nsec": 0,
            "tot_dur": 10000000000.0,
            "flows": 10,
            "packetins": 10,
            "pktperflow": 200,
            "byteperflow": 12000,
            "pktrate": 500,
            "Pairflow": 1,
            "Protocol": "TCP",
            "port_no": 1,
            "tx_bytes": 50000,
            "rx_bytes": 50000,
            "tx_kbps": 100,
            "rx_kbps": 100,
            "tot_kbps": 200,
            "src_ip": "10.0.0.100",
            "dst_ip": "10.0.0.1",
        }
        self.app.inspect_and_mitigate_flows(dpid=1, rows=[server_row], dp=dp)
        self.assertFalse(is_ip_blocked("10.0.0.100"))

    def test_attack_flow_blocked(self):
        dp = MagicMock()
        dp.id = 1
        attack_row = {
            "pktcount": 2500,
            "bytecount": 150000,
            "dur": 5,
            "dur_nsec": 0,
            "tot_dur": 5000000000.0,
            "flows": 50,
            "packetins": 50,
            "pktperflow": 50,
            "byteperflow": 3000,
            "pktrate": 500,
            "Pairflow": 0,
            "Protocol": "TCP",
            "port_no": 1,
            "tx_bytes": 200000,
            "rx_bytes": 200000,
            "tx_kbps": 400,
            "rx_kbps": 400,
            "tot_kbps": 800,
            "src_ip": "10.0.0.11",
            "dst_ip": "10.0.0.100",
        }
        self.app.inspect_and_mitigate_flows(dpid=1, rows=[attack_row], dp=dp)
        self.assertTrue(is_ip_blocked("10.0.0.11"))
        self.assertEqual(len(self.app.mitigation_events), 1)
        self.assertGreaterEqual(self.app.mitigation_events[0]["mitigation_latency_ms"], 0.0)


class TestIoTAdaptivePolling(unittest.TestCase):
    def test_urgency_signal_scales_on_packetin_flow_and_attack(self):
        sig_idle, _, _, _ = compute_iot_urgency_signal([], packetins=0, n_flows=4, attacks_in_poll=0)
        self.assertLess(sig_idle, 0.1)

        sig_syn, _, pktin_s, _ = compute_iot_urgency_signal([], packetins=50, n_flows=10, attacks_in_poll=0)
        self.assertEqual(pktin_s, 1.0)
        self.assertEqual(sig_syn, 1.0)

        sig_att, _, _, _ = compute_iot_urgency_signal([{"tot_kbps": ""}], packetins=0, n_flows=2, attacks_in_poll=1)
        self.assertEqual(sig_att, 1.0)

    def test_urgency_signal_ignores_blocked_and_stale_flows(self):
        clear_all_blocks()
        dp = MagicMock()
        dp.id = 1
        dp.ofproto = None
        dp.ofproto_parser = None
        install_drop_rule(dp, "10.0.0.11")

        # Forward + reverse flows involving blocked attacker + idle stale entries + 5 live sensor flows
        rows = (
            [{"src_ip": "10.0.0.11", "dst_ip": "10.0.0.100", "dur": 1, "pktrate": 0, "tot_kbps": 100.0} for _ in range(200)]
            + [{"src_ip": "10.0.0.100", "dst_ip": "10.0.0.11", "dur": 4, "pktrate": 5, "tot_kbps": 100.0} for _ in range(200)]
            + [{"src_ip": "10.0.0.12", "dst_ip": "10.0.0.100", "dur": 10, "pktrate": 0, "tot_kbps": 100.0} for _ in range(100)]
            + [{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.100", "dur": 10, "pktrate": 20, "tot_kbps": 100.0} for _ in range(5)]
        )
        sig, _, _, flow_stress = compute_iot_urgency_signal(
            rows, packetins=0, n_flows=len(rows), attacks_in_poll=0, flow_scale=200.0
        )
        self.assertAlmostEqual(flow_stress, 5.0 / 200.0, places=5)
        self.assertLess(sig, 0.50)
        clear_all_blocks()

    def test_adaptive_interval_contracts_and_relaxes(self):
        iv_idle, ewma, _, _ = choose_iot_poll_interval("adaptive", 0.0, 2.0, None, 2.0, 0)
        self.assertEqual(iv_idle, 2.0)

        iv_burst, ewma2, score, _ = choose_iot_poll_interval("adaptive", 1.0, iv_idle, ewma, 1.0, 0)
        self.assertGreater(score, 0.4)
        self.assertLess(iv_burst, iv_idle)

    def test_threshold_and_fixed_strategies(self):
        iv_f5, _, _, _ = choose_iot_poll_interval("fixed_5", 1.0, 5.0, None, 5.0, 0)
        self.assertEqual(iv_f5, 5.0)

        iv_f1, _, _, _ = choose_iot_poll_interval("fixed_1", 1.0, 1.0, None, 1.0, 0)
        self.assertEqual(iv_f1, 1.0)

        iv_th_fast, _, _, below = choose_iot_poll_interval("threshold", 0.8, 2.0, None, 2.0, 0)
        self.assertEqual(iv_th_fast, 0.5)
        self.assertEqual(below, 0)

        iv_th_hold, _, _, below = choose_iot_poll_interval("threshold", 0.2, 0.5, None, 0.5, 1)
        self.assertEqual(iv_th_hold, 0.5)
        self.assertEqual(below, 2)

        iv_th_relax, _, _, below = choose_iot_poll_interval("threshold", 0.2, 0.5, None, 0.5, 2)
        self.assertEqual(iv_th_relax, 2.0)
        self.assertEqual(below, 0)


class TestFlowPredictionLoggingAndEvaluation(unittest.TestCase):
    def setUp(self):
        clear_all_blocks()
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self):
        clear_all_blocks()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_ground_truth_labeling_window_and_attacker_ip(self):
        self.assertEqual(compute_ground_truth_label("syn", "10.0.0.11", 14.9, "10.0.0.11", 15.0, 35.0), 0)
        self.assertEqual(compute_ground_truth_label("syn", "10.0.0.11", 15.0, "10.0.0.11", 15.0, 35.0), 1)
        self.assertEqual(compute_ground_truth_label("syn", "10.0.0.11", 35.0, "10.0.0.11", 15.0, 35.0), 1)
        self.assertEqual(compute_ground_truth_label("syn", "10.0.0.11", 35.1, "10.0.0.11", 15.0, 35.0), 0)
        self.assertEqual(compute_ground_truth_label("syn", "10.0.0.1", 20.0, "10.0.0.11", 15.0, 35.0), 0)
        self.assertEqual(compute_ground_truth_label("syn", "10.0.0.100", 20.0, "10.0.0.11", 15.0, 35.0), 0)
        self.assertEqual(compute_ground_truth_label("benign", "10.0.0.11", 20.0, None, 15.0, 35.0), 0)

    def test_extract_flow_ports_supports_non_dict_ryu_ofpmatch(self):
        class FakeOFPMatch:
            def __init__(self, fields):
                self._fields = fields

            def get(self, key, default=None):
                return self._fields.get(key, default)

        class FakeFlow:
            def __init__(self, fields):
                self.match = FakeOFPMatch(fields)

        flow = FakeFlow({
            "ipv4_src": "10.0.0.2",
            "ipv4_dst": "10.0.0.100",
            "ip_proto": 6,
            "tcp_src": 54321,
            "tcp_dst": 5202,
        })
        self.assertEqual(_extract_flow_ports(flow), (54321, 5202))

    def test_flow_prediction_logging_excludes_skipped_guards(self):
        app = LiveDDoSDetectorApp()
        dp = MagicMock()
        dp.id = 1
        dp.ofproto = None
        dp.ofproto_parser = None

        app._begin_iot_run({
            "run_id": "syn_adaptive",
            "strategy": "adaptive",
            "attack_type": "syn",
            "attacker_ip": "10.0.0.11",
            "attack_start_sec": 15.0,
            "attack_end_sec": 35.0,
            "results_root": self.tmpdir,
            "log_flow_predictions": True,
            "start_mono": time.monotonic() - 20.0,
        })

        install_drop_rule(dp, "10.0.0.13")
        rows = [
            {"src_ip": "", "dst_ip": "10.0.0.100", "pktcount": 100, "pktrate": 50, "tot_kbps": 100.0},  # non_ip
            {"src_ip": "10.0.0.100", "dst_ip": "10.0.0.1", "pktcount": 100, "pktrate": 50, "tot_kbps": 100.0},  # protected_ip
            {"src_ip": "10.0.0.13", "dst_ip": "10.0.0.100", "pktcount": 100, "pktrate": 50, "tot_kbps": 100.0},  # already_blocked
            {"src_ip": "10.0.0.4", "dst_ip": "10.0.0.100", "pktcount": 2, "pktrate": 1, "tot_kbps": 5.0},  # volumetric_guard
            {  # Benign evaluated
                "pktcount": 40, "bytecount": 4000, "dur": 10, "dur_nsec": 0, "tot_dur": 1e10,
                "flows": 5, "packetins": 1, "pktperflow": 8, "byteperflow": 800, "pktrate": 4,
                "Pairflow": 1, "Protocol": "TCP", "port_no": 2,
                "tx_bytes": 5000, "rx_bytes": 5000, "tx_kbps": 10, "rx_kbps": 10, "tot_kbps": 20.0,
                "src_ip": "10.0.0.1", "dst_ip": "10.0.0.100",
            },
            {  # Attack evaluated
                "pktcount": 2500, "bytecount": 150000, "dur": 5, "dur_nsec": 0, "tot_dur": 5e9,
                "flows": 50, "packetins": 50, "pktperflow": 50, "byteperflow": 3000, "pktrate": 500,
                "Pairflow": 0, "Protocol": "TCP", "port_no": 8,
                "tx_bytes": 200000, "rx_bytes": 200000, "tx_kbps": 400, "rx_kbps": 400, "tot_kbps": 800.0,
                "src_ip": "10.0.0.11", "dst_ip": "10.0.0.100",
            },
        ]
        ports = [(0, 0), (80, 5000), (1234, 80), (1111, 80), (50001, 5201), (4321, 80)]
        app.inspect_and_mitigate_flows(dpid=1, rows=rows, dp=dp, flow_ports=ports)

        self.assertEqual(app.skipped_counts, {
            "non_ip": 1,
            "protected_ip": 1,
            "already_blocked": 1,
            "volumetric_guard": 1,
        })
        self.assertEqual(app._iot_predictions_logged, 2)

        pred_csv = os.path.join(self.tmpdir, "syn_adaptive", "flow_predictions.csv")
        with open(pred_csv, "r", encoding="utf-8") as fh:
            logged = list(csv.DictReader(fh))
        self.assertEqual(len(logged), 2)
        self.assertEqual(logged[0]["src_ip"], "10.0.0.1")
        self.assertEqual(logged[0]["ground_truth"], "0")
        self.assertEqual(logged[0]["src_port"], "50001")
        self.assertEqual(logged[0]["dst_port"], "5201")
        self.assertEqual(logged[1]["src_ip"], "10.0.0.11")
        self.assertEqual(logged[1]["ground_truth"], "1")
        self.assertEqual(logged[1]["predicted_class"], "1")

    def test_evaluate_results_dir_deduplicates_by_5tuple_max_prob(self):
        run_dir = os.path.join(self.tmpdir, "syn_adaptive")
        os.makedirs(run_dir, exist_ok=True)
        with open(os.path.join(run_dir, "controller_summary.json"), "w", encoding="utf-8") as sfh:
            json.dump({
                "strategy": "adaptive",
                "skipped_counts": {"non_ip": 2, "protected_ip": 10, "already_blocked": 50, "volumetric_guard": 5},
            }, sfh)
        with open(os.path.join(run_dir, "flow_predictions.csv"), "w", newline="", encoding="utf-8") as cfh:
            w = csv.writer(cfh)
            w.writerow([
                "strategy", "attack_scenario", "elapsed_sec", "src_ip", "dst_ip",
                "protocol", "src_port", "dst_port", "ground_truth",
                "prediction_probability", "predicted_class",
            ])
            # Same attack 5-tuple observed twice: max prob = 0.80 -> TP
            w.writerow(["adaptive", "syn", "16.0", "10.0.0.11", "10.0.0.100", "TCP", "1001", "80", "1", "0.30", "0"])
            w.writerow(["adaptive", "syn", "17.0", "10.0.0.11", "10.0.0.100", "TCP", "1001", "80", "1", "0.80", "1"])
            # Same benign 5-tuple observed twice: max prob = 0.60 -> FP
            w.writerow(["adaptive", "syn", "16.0", "10.0.0.5", "10.0.0.100", "ICMP", "0", "0", "0", "0.10", "0"])
            w.writerow(["adaptive", "syn", "17.0", "10.0.0.5", "10.0.0.100", "ICMP", "0", "0", "0", "0.60", "1"])
            # Benign 5-tuple: max prob = 0.05 -> TN
            w.writerow(["adaptive", "syn", "16.0", "10.0.0.1", "10.0.0.100", "TCP", "5001", "5201", "0", "0.05", "0"])

        res = evaluate_results_dir(self.tmpdir, threshold=0.5)
        self.assertEqual(len(res["strategies"]), 1)
        s = res["strategies"][0]
        self.assertEqual(s["unique_flows_evaluated"], 3)
        self.assertEqual(s["raw_predictions"], 5)
        self.assertEqual((s["tp"], s["fp"], s["tn"], s["fn"]), (1, 1, 1, 0))
        self.assertAlmostEqual(s["recall"], 1.0)
        self.assertAlmostEqual(s["precision"], 0.5)
        self.assertAlmostEqual(s["fpr"], 0.5)
        self.assertEqual(s["total_skipped"], 67)

    def test_detection_only_mode_evaluates_all_flows_without_blocking(self):
        app = LiveDDoSDetectorApp()
        dp = MagicMock()
        dp.id = 1
        dp.ofproto = None
        dp.ofproto_parser = None

        app._begin_iot_run({
            "run_id": "syn_adaptive",
            "strategy": "adaptive",
            "attack_type": "syn",
            "attacker_ip": "10.0.0.11",
            "attack_start_sec": 15.0,
            "attack_end_sec": 35.0,
            "results_root": self.tmpdir,
            "log_flow_predictions": True,
            "disable_mitigation": True,
            "start_mono": time.monotonic() - 20.0,
        })

        base_attack = {
            "pktcount": 2500, "bytecount": 150000, "dur": 5, "dur_nsec": 0, "tot_dur": 5e9,
            "flows": 50, "packetins": 50, "pktperflow": 50, "byteperflow": 3000, "pktrate": 500,
            "Pairflow": 0, "Protocol": "TCP", "port_no": 8,
            "tx_bytes": 200000, "rx_bytes": 200000, "tx_kbps": 400, "rx_kbps": 400, "tot_kbps": 800.0,
            "src_ip": "10.0.0.11", "dst_ip": "10.0.0.100",
        }
        rows = [dict(base_attack), dict(base_attack)]
        ports = [(1001, 80), (1002, 80)]
        app.inspect_and_mitigate_flows(dpid=1, rows=rows, dp=dp, flow_ports=ports)

        self.assertFalse(is_ip_blocked("10.0.0.11"))
        self.assertEqual(app.skipped_counts["already_blocked"], 0)
        self.assertEqual(app._iot_predictions_logged, 2)
        dp.send_msg.assert_not_called()

        pred_csv = os.path.join(self.tmpdir, "syn_adaptive", "flow_predictions.csv")
        with open(pred_csv, "r", encoding="utf-8") as fh:
            logged = list(csv.DictReader(fh))
        self.assertEqual(len(logged), 2)
        self.assertEqual(logged[0]["src_port"], "1001")
        self.assertEqual(logged[1]["src_port"], "1002")


if __name__ == "__main__":
    unittest.main()

