"""
Unit tests for controller.ddos_detector and mitigation.flow_rules.
Python 3.9 compatible.
"""

import os
import sys
import unittest
from unittest.mock import MagicMock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from controller.ddos_detector import LiveDDoSDetectorApp, PROTOCOL_MAP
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


if __name__ == "__main__":
    unittest.main()

