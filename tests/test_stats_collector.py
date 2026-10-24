"""
Unit tests for controller/ryu_apps/stats_collector.py.
Verifies the 18 Kaggle feature extraction, rate calculations, Pairflow symmetry,
and CSV/manifest export.
"""

import json
import os
import shutil
import tempfile
import unittest
from types import SimpleNamespace

from controller.ryu_apps.stats_collector import (
    KAGGLE_FEATURE_COLUMNS,
    StatsFeatureEngine,
    proto_to_str,
)


class TestStatsFeatureEngine(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.engine = StatsFeatureEngine(run_id="test_run", output_dir=self.test_dir)

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_proto_to_str_mapping(self):
        """Verify protocol integer mapping to schema strings."""
        self.assertEqual(proto_to_str(6), "TCP")
        self.assertEqual(proto_to_str(17), "UDP")
        self.assertEqual(proto_to_str(1), "ICMP")
        self.assertEqual(proto_to_str(99), "OTHER")
        self.assertEqual(proto_to_str(None), "OTHER")

    def test_packetin_counter_and_reset(self):
        """Verify windowed PacketIn accumulation and atomic reset."""
        self.engine.increment_packetin(5)
        self.engine.increment_packetin(3)
        self.assertEqual(self.engine.packetin_counter, 8)

        count = self.engine.get_and_reset_packetins()
        self.assertEqual(count, 8)
        self.assertEqual(self.engine.packetin_counter, 0)

    def test_port_stats_rate_calculation(self):
        """Verify port bandwidth rate derivation (tx_kbps, rx_kbps, tot_kbps)."""
        t0 = 1000.0
        t1 = 1005.0  # 5 second interval

        # Initial poll (baseline)
        p0 = self.engine.update_port_stats(dpid=1, port_no=1, tx_bytes=10000, rx_bytes=20000, now=t0)
        self.assertEqual(p0["tx_kbps"], 0)
        self.assertEqual(p0["rx_kbps"], 0.0)

        # Second poll: 50,000 bytes tx delta, 100,000 bytes rx delta over 5 seconds
        # tx_kbps = (50000 * 8) / (5 * 1000) = 80 kbps
        # rx_kbps = (100000 * 8) / (5 * 1000) = 160.0 kbps
        p1 = self.engine.update_port_stats(dpid=1, port_no=1, tx_bytes=60000, rx_bytes=120000, now=t1)
        self.assertEqual(p1["tx_kbps"], 80)
        self.assertEqual(p1["rx_kbps"], 160.0)
        self.assertEqual(p1["tot_kbps"], 240.0)

    def test_extract_features_schema_conformance(self):
        """Verify extracted flow rows match all 18 Kaggle features in schema."""
        # Mock switch port stats
        self.engine.update_port_stats(dpid=1, port_no=1, tx_bytes=5000, rx_bytes=2000, now=100.0)

        # Mock FlowStats object
        mock_flow = SimpleNamespace(
            packet_count=150,
            byte_count=15000,
            duration_sec=10,
            duration_nsec=500000000,
            match={
                "in_port": 1,
                "ip_proto": 6,
                "ipv4_src": "10.0.0.1",
                "ipv4_dst": "10.0.0.100",
                "tcp_src": 54321,
                "tcp_dst": 80
            }
        )

        rows = self.engine.extract_features_from_flows(
            dpid=1,
            flows=[mock_flow],
            packetins=12,
            now=100.0,
            label=0
        )

        self.assertEqual(len(rows), 1)
        row = rows[0]

        # Verify all 18 Kaggle feature keys exist
        for col in KAGGLE_FEATURE_COLUMNS:
            self.assertIn(col, row, f"Missing Kaggle feature: {col}")

        # Check values
        self.assertEqual(row["pktcount"], 150)
        self.assertEqual(row["bytecount"], 15000)
        self.assertEqual(row["dur"], 10)
        self.assertEqual(row["dur_nsec"], 500000000)
        self.assertAlmostEqual(row["tot_dur"], 10.5, places=3)
        self.assertEqual(row["flows"], 1)
        self.assertEqual(row["packetins"], 12)
        self.assertEqual(row["pktperflow"], 150)
        self.assertEqual(row["byteperflow"], 15000)
        self.assertEqual(row["Protocol"], "TCP")
        self.assertEqual(row["port_no"], 1)
        self.assertEqual(row["Pairflow"], 0)  # No reciprocal flow yet

    def test_pairflow_detection(self):
        """Verify Pairflow indicator is 1 when complementary reverse flow exists."""
        # Forward flow: 10.0.0.1:5000 -> 10.0.0.100:80 (TCP)
        flow_fwd = SimpleNamespace(
            packet_count=100,
            byte_count=10000,
            duration_sec=5,
            duration_nsec=0,
            match={
                "in_port": 1,
                "ip_proto": 6,
                "ipv4_src": "10.0.0.1",
                "ipv4_dst": "10.0.0.100",
                "tcp_src": 5000,
                "tcp_dst": 80
            }
        )

        # Reverse flow: 10.0.0.100:80 -> 10.0.0.1:5000 (TCP)
        flow_rev = SimpleNamespace(
            packet_count=95,
            byte_count=9500,
            duration_sec=5,
            duration_nsec=0,
            match={
                "in_port": 2,
                "ip_proto": 6,
                "ipv4_src": "10.0.0.100",
                "ipv4_dst": "10.0.0.1",
                "tcp_src": 80,
                "tcp_dst": 5000
            }
        )

        rows = self.engine.extract_features_from_flows(
            dpid=1,
            flows=[flow_fwd, flow_rev],
            packetins=0,
            now=200.0,
            label=0
        )

        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["Pairflow"], 1, "Forward flow must detect reverse flow")
        self.assertEqual(rows[1]["Pairflow"], 1, "Reverse flow must detect forward flow")

    def test_pktrate_delta_calculation(self):
        """Verify pktrate accurately reflects packet delta divided by delta time."""
        flow = SimpleNamespace(
            packet_count=100,
            byte_count=10000,
            duration_sec=2,
            duration_nsec=0,
            match={"in_port": 1, "ip_proto": 17, "ipv4_src": "10.0.0.2", "ipv4_dst": "10.0.0.100", "udp_src": 1883, "udp_dst": 1883}
        )

        # First sample at t = 10.0
        r1 = self.engine.extract_features_from_flows(dpid=1, flows=[flow], packetins=0, now=10.0)
        self.assertEqual(r1[0]["pktrate"], 0)

        # Second sample at t = 15.0 (+5s) with 500 more packets
        flow.packet_count = 600
        r2 = self.engine.extract_features_from_flows(dpid=1, flows=[flow], packetins=0, now=15.0)
        # 500 packets / 5 seconds = 100 pkts/sec
        self.assertEqual(r2[0]["pktrate"], 100)

    def test_csv_and_manifest_writing(self):
        """Verify CSV rows are persisted and manifest metadata is updated."""
        flow = SimpleNamespace(
            packet_count=50,
            byte_count=5000,
            duration_sec=1,
            duration_nsec=0,
            match={"in_port": 1, "ip_proto": 1, "ipv4_src": "10.0.0.3", "ipv4_dst": "10.0.0.100"}
        )

        rows = self.engine.extract_features_from_flows(dpid=1, flows=[flow], packetins=2, now=50.0)
        self.engine.write_rows_to_csv(rows)

        # Check CSV existence and line count
        self.assertTrue(os.path.exists(self.engine.csv_path))
        with open(self.engine.csv_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
            self.assertEqual(len(lines), 2)  # Header + 1 row

        # Check manifest existence and contents
        self.assertTrue(os.path.exists(self.engine.manifest_path))
        with open(self.engine.manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)
            self.assertEqual(manifest["run_id"], "test_run")
            self.assertEqual(manifest["total_rows_written"], 1)
            self.assertEqual(manifest["total_polls"], 1)


if __name__ == "__main__":
    unittest.main()
