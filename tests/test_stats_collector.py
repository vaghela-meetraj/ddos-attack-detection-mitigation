"""
tests/test_stats_collector.py

Unit tests for controller/ryu_apps/stats_collector.py.

Coverage:
  - flow_endpoints()          pure helper (IPv4 present, non-IP / missing fields -> None)
  - compute_pairflow()        5-tuple matching, solo flow, cross-switch isolation,
                              non-IP flows explicitly get Pairflow=0 (no collapsed signatures)
  - flows built like learning switch:
                              IPv4 with ports, IPv4 without ports, non-IP L2 flows
  - read_run_id()             file present, file absent, empty file
  - proto_to_str()            TCP/UDP/ICMP/OTHER/None
  - StatsFeatureEngine:
      - packetin counter and reset
      - port rates calculation
      - port stats race handling (skip kbps computation when port cache is empty)
      - schema conformance (all 18 columns + metadata)
      - priority-0 (table-miss) skipped in rows and in flows count
      - pktrate delta calculation
      - 30s stale cache eviction
      - run_id="none" guard (does not write rows)
      - CSV and manifest writing (5 spec fields + epoch float timestamp)
  - Multipart buffering       via direct buffer manipulation (no Ryu runtime)
"""

import csv
import json
import os
import shutil
import tempfile
import unittest
from types import SimpleNamespace as NS

from controller.ryu_apps.stats_collector import (
    ALL_COLUMNS,
    KAGGLE_FEATURE_COLUMNS,
    METADATA_COLUMNS,
    StatsFeatureEngine,
StatsCollectorApp,
    compute_pairflow,
    flow_endpoints,
    flow_signature_5tuple,
    proto_to_str,
    read_run_id,
    RUN_ID_FILE,
)


# ---------------------------------------------------------------------------
# Helpers for building fake flow-stat objects
# ---------------------------------------------------------------------------

def _fl(src: str, dst: str, priority: int = 10, in_port: int = 1) -> NS:
    """Build a fake FlowStats object with IPv4 match fields."""
    return NS(
        priority=priority,
        packet_count=100,
        byte_count=10000,
        duration_sec=5,
        duration_nsec=0,
        match={"in_port": in_port, "eth_type": 0x0800, "ipv4_src": src, "ipv4_dst": dst, "ip_proto": 6},
    )


def _fl_5tuple(
    src: str,
    dst: str,
    src_port: int,
    dst_port: int,
    proto: int = 6,
    priority: int = 10,
    in_port: int = 1,
) -> NS:
    """Build a fake FlowStats object with full 5-tuple match fields."""
    return NS(
        priority=priority,
        packet_count=100,
        byte_count=10000,
        duration_sec=5,
        duration_nsec=0,
        match={
            "in_port": in_port,
            "eth_type": 0x0800,
            "ipv4_src": src,
            "ipv4_dst": dst,
            "ip_proto": proto,
            "tcp_src": src_port,
            "tcp_dst": dst_port,
        },
    )


def _fl_mac(src: str, dst: str, priority: int = 10, in_port: int = 1) -> NS:
    """Build a fake FlowStats object with only MAC match fields (no IPv4)."""
    return NS(
        priority=priority,
        packet_count=50,
        byte_count=5000,
        duration_sec=2,
        duration_nsec=0,
        match={"in_port": in_port, "eth_src": src, "eth_dst": dst},
    )


def _table_miss() -> NS:
    """Build a fake table-miss flow entry (priority 0, wildcard match)."""
    return NS(
        priority=0,
        packet_count=999,
        byte_count=99900,
        duration_sec=100,
        duration_nsec=0,
        match={},
    )


# ===========================================================================
# Tests for module-level pure helpers
# ===========================================================================

class TestFlowEndpoints(unittest.TestCase):
    """Tests for flow_endpoints()."""

    def test_ipv4_fields_returned(self):
        """IPv4 fields are returned as endpoints."""
        m = {
            "ipv4_src": "10.0.0.1",
            "ipv4_dst": "10.0.0.2",
            "eth_src": "aa:bb:cc:dd:ee:ff",
            "eth_dst": "11:22:33:44:55:66",
        }
        self.assertEqual(flow_endpoints(m), ("10.0.0.1", "10.0.0.2"))

    def test_non_ip_returns_none(self):
        """Non-IP flows (e.g. only MACs) return None to avoid collapsed signatures."""
        m = {"eth_src": "aa:bb", "eth_dst": "cc:dd"}
        self.assertIsNone(flow_endpoints(m))

    def test_returns_none_when_dst_missing(self):
        """Returns None if only src is present."""
        m = {"ipv4_src": "10.0.0.1"}
        self.assertIsNone(flow_endpoints(m))

    def test_returns_none_when_both_missing(self):
        """Returns None for empty match."""
        self.assertIsNone(flow_endpoints({}))

    def test_object_with_get(self):
        """Accepts any object that has a .get() method (e.g., Ryu OFPMatch)."""
        class FakeMatch:
            def get(self, key, default=None):
                d = {"ipv4_src": "1.2.3.4", "ipv4_dst": "5.6.7.8"}
                return d.get(key, default)

        self.assertEqual(flow_endpoints(FakeMatch()), ("1.2.3.4", "5.6.7.8"))


class TestComputePairflow(unittest.TestCase):
    """Tests for compute_pairflow()."""

    def test_symmetric_pair_found(self):
        """Both flows get Pairflow=1 when (src,dst) and (dst,src) are present."""
        result = compute_pairflow(
            [_fl("10.0.0.1", "10.0.0.2"), _fl("10.0.0.2", "10.0.0.1")]
        )
        self.assertEqual(result, [1, 1])

    def test_no_pair_returns_zero(self):
        """Single unmatched flow gets Pairflow=0."""
        result = compute_pairflow([_fl("10.0.0.1", "10.0.0.2")])
        self.assertEqual(result, [0])

    def test_three_flows_one_asymmetric(self):
        """Only the symmetric pair gets 1; the asymmetric lone flow gets 0."""
        flows = [
            _fl("10.0.0.1", "10.0.0.2"),
            _fl("10.0.0.2", "10.0.0.1"),
            _fl("10.0.0.3", "10.0.0.4"),  # no reverse
        ]
        result = compute_pairflow(flows)
        self.assertEqual(result, [1, 1, 0])

    def test_non_ip_flows_explicitly_zero(self):
        """Non-IP flows (e.g. MAC only) get Pairflow=0 explicitly (no collapsed signatures)."""
        result = compute_pairflow(
            [_fl_mac("aa:bb", "cc:dd"), _fl_mac("cc:dd", "aa:bb")]
        )
        self.assertEqual(result, [0, 0])

    def test_reverse_on_different_switch_not_counted(self):
        """Pairflow is per-poll per-switch: two separate lists must not cross."""
        sw1_flows = [_fl("10.0.0.1", "10.0.0.2")]  # switch 1 — no reverse here
        sw2_flows = [_fl("10.0.0.2", "10.0.0.1")]  # switch 2 — no fwd here
        self.assertEqual(compute_pairflow(sw1_flows), [0])
        self.assertEqual(compute_pairflow(sw2_flows), [0])

    def test_empty_list(self):
        """Empty flow list returns empty result."""
        self.assertEqual(compute_pairflow([]), [])

    def test_flow_with_no_endpoints_gets_zero(self):
        """Flows whose match has no address fields get Pairflow=0."""
        no_addr = NS(
            priority=10, packet_count=10, byte_count=1000,
            duration_sec=1, duration_nsec=0,
            match={},
        )
        self.assertEqual(compute_pairflow([no_addr]), [0])

    def test_table_miss_excluded_before_compute(self):
        """Table-miss entry gets Pairflow=0 and does not confuse real flows."""
        real_flow = _fl("10.0.0.1", "10.0.0.2")
        miss = _table_miss()
        non_miss = [f for f in [real_flow, miss] if f.priority > 0]
        self.assertEqual(compute_pairflow(non_miss), [0])

    def test_flows_built_exactly_like_learning_switch_installs(self):
        """Test feeding flows built exactly like the learning switch installs them:
        1. IPv4 flows with ports (MATCH_PORTS=True).
        2. IPv4 flows without ports (MATCH_PORTS=False or > MAX_FLOWS_PER_SWITCH).
        3. Non-IP L2 flows (ARP).
        """
        # Case 1: IPv4 flows with L4 ports
        fwd_port = NS(
            priority=10, packet_count=100, byte_count=1000, duration_sec=5, duration_nsec=0,
            match={
                "in_port": 1,
                "eth_type": 0x0800,
                "ipv4_src": "10.0.0.1",
                "ipv4_dst": "10.0.0.100",
                "ip_proto": 6,
                "tcp_src": 5000,
                "tcp_dst": 80,
            },
        )
        rev_port = NS(
            priority=10, packet_count=100, byte_count=1000, duration_sec=5, duration_nsec=0,
            match={
                "in_port": 2,
                "eth_type": 0x0800,
                "ipv4_src": "10.0.0.100",
                "ipv4_dst": "10.0.0.1",
                "ip_proto": 6,
                "tcp_src": 80,
                "tcp_dst": 5000,
            },
        )
        self.assertEqual(compute_pairflow([fwd_port, rev_port]), [1, 1])

        # Case 2: IPv4 flows without L4 ports (IP-only match)
        fwd_ip = NS(
            priority=10, packet_count=100, byte_count=1000, duration_sec=5, duration_nsec=0,
            match={
                "in_port": 1,
                "eth_type": 0x0800,
                "ipv4_src": "10.0.0.1",
                "ipv4_dst": "10.0.0.100",
                "ip_proto": 6,
            },
        )
        rev_ip = NS(
            priority=10, packet_count=100, byte_count=1000, duration_sec=5, duration_nsec=0,
            match={
                "in_port": 2,
                "eth_type": 0x0800,
                "ipv4_src": "10.0.0.100",
                "ipv4_dst": "10.0.0.1",
                "ip_proto": 6,
            },
        )
        self.assertEqual(compute_pairflow([fwd_ip, rev_ip]), [1, 1])

        # Case 3: Non-IP flows (L2 only)
        fwd_l2 = NS(
            priority=10, packet_count=50, byte_count=500, duration_sec=2, duration_nsec=0,
            match={"in_port": 1, "eth_src": "00:00:00:00:00:01", "eth_dst": "00:00:00:00:00:02"},
        )
        rev_l2 = NS(
            priority=10, packet_count=50, byte_count=500, duration_sec=2, duration_nsec=0,
            match={"in_port": 2, "eth_src": "00:00:00:00:00:02", "eth_dst": "00:00:00:00:00:01"},
        )
        self.assertEqual(compute_pairflow([fwd_l2, rev_l2]), [0, 0])


class TestReadRunId(unittest.TestCase):
    """Tests for read_run_id()."""

    def setUp(self):
        self._tmpfile = tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", delete=False, encoding="utf-8"
        )
        self._orig = __import__(
            "controller.ryu_apps.stats_collector",
            fromlist=["RUN_ID_FILE"]
        )
        self._orig_val = self._orig.RUN_ID_FILE

    def tearDown(self):
        try:
            os.unlink(self._tmpfile.name)
        except OSError:
            pass
        self._orig.RUN_ID_FILE = self._orig_val

    def test_reads_value_from_file(self):
        self._tmpfile.write("run_04_syn_flood_high\n")
        self._tmpfile.close()
        self._orig.RUN_ID_FILE = self._tmpfile.name
        self.assertEqual(read_run_id(), "run_04_syn_flood_high")

    def test_file_missing_returns_none(self):
        self._orig.RUN_ID_FILE = "/nonexistent/path/sdn_run_id.txt"
        self.assertEqual(read_run_id(), "none")

    def test_empty_file_returns_none(self):
        self._tmpfile.write("   \n")
        self._tmpfile.close()
        self._orig.RUN_ID_FILE = self._tmpfile.name
        self.assertEqual(read_run_id(), "none")


class TestProtoToStr(unittest.TestCase):
    """Tests for proto_to_str()."""

    def test_tcp(self):
        self.assertEqual(proto_to_str(6), "TCP")

    def test_udp(self):
        self.assertEqual(proto_to_str(17), "UDP")

    def test_icmp(self):
        self.assertEqual(proto_to_str(1), "ICMP")

    def test_other_number(self):
        self.assertEqual(proto_to_str(47), "OTHER")

    def test_none(self):
        self.assertEqual(proto_to_str(None), "OTHER")


# ===========================================================================
# Tests for StatsFeatureEngine
# ===========================================================================

class TestStatsFeatureEngine(unittest.TestCase):
    """Unit tests for StatsFeatureEngine feature extraction and persistence."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.engine = StatsFeatureEngine(output_dir=self.tmpdir, poll_sec=5.0)

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    # -----------------------------------------------------------------------
    # PacketIn counter
    # -----------------------------------------------------------------------

    def test_packetin_accumulates(self):
        self.engine.increment_packetin(3)
        self.engine.increment_packetin(2)
        self.assertEqual(self.engine.packetin_counter, 5)

    def test_packetin_reset(self):
        self.engine.increment_packetin(8)
        val = self.engine.get_and_reset_packetins()
        self.assertEqual(val, 8)
        self.assertEqual(self.engine.packetin_counter, 0)

    # -----------------------------------------------------------------------
    # Port stats
    # -----------------------------------------------------------------------

    def test_port_stats_first_poll_is_zero(self):
        p = self.engine.update_port_stats(1, 1, tx_bytes=1000, rx_bytes=2000, now=100.0)
        self.assertEqual(p["tx_kbps"], 0)
        self.assertEqual(p["rx_kbps"], 0.0)
        self.assertEqual(p["tot_kbps"], 0.0)

    def test_port_stats_rate_calculation(self):
        """tx_kbps = (50000 bytes * 8 bits) / (5 s * 1000) = 80 kbps."""
        self.engine.update_port_stats(1, 1, tx_bytes=10000, rx_bytes=20000, now=1000.0)
        p = self.engine.update_port_stats(1, 1, tx_bytes=60000, rx_bytes=120000, now=1005.0)
        self.assertEqual(p["tx_kbps"], 80)
        self.assertEqual(p["rx_kbps"], 160.0)
        self.assertEqual(p["tot_kbps"], 240.0)

    def test_port_stats_race_skips_kbps_computation(self):
        """If port cache for that dpid has no entry yet, kbps computation is skipped."""
        flow = _fl("10.0.0.1", "10.0.0.2")
        rows = self.engine.extract_features_from_flows(
            dpid=99, flows=[flow], packetins=0, run_id="test", now=100.0
        )
        self.assertEqual(rows[0]["tx_kbps"], "")
        self.assertEqual(rows[0]["rx_kbps"], "")
        self.assertEqual(rows[0]["tot_kbps"], "")

    # -----------------------------------------------------------------------
    # extract_features_from_flows — schema conformance & Pairflow
    # -----------------------------------------------------------------------

    def test_schema_conformance_all_columns_present(self):
        """Every column in KAGGLE_FEATURE_COLUMNS must appear in each row."""
        self.engine.update_port_stats(1, 1, 5000, 2000, now=100.0)
        flow = _fl("10.0.0.1", "10.0.0.100")
        rows = self.engine.extract_features_from_flows(
            dpid=1, flows=[flow], packetins=5, run_id="test_run", now=100.0
        )
        self.assertEqual(len(rows), 1)
        for col in KAGGLE_FEATURE_COLUMNS:
            self.assertIn(col, rows[0], f"Feature column {col} missing from extracted row")
        for col in METADATA_COLUMNS:
            self.assertIn(col, rows[0], f"Metadata column {col} missing from extracted row")

    def test_pairflow_found(self):
        """Pairflow = 1 when both forward and reverse flow are present."""
        f_fwd = _fl("10.0.0.1", "10.0.0.2")
        f_rev = _fl("10.0.0.2", "10.0.0.1")
        rows = self.engine.extract_features_from_flows(
            dpid=1, flows=[f_fwd, f_rev], packetins=0, run_id="test", now=100.0
        )
        self.assertEqual(rows[0]["Pairflow"], 1, "Forward flow should have Pairflow=1")
        self.assertEqual(rows[1]["Pairflow"], 1, "Reverse flow should have Pairflow=1")

    def test_pairflow_not_found(self):
        """Pairflow = 0 when only one direction is present."""
        f_fwd = _fl("10.0.0.1", "10.0.0.2")
        rows = self.engine.extract_features_from_flows(
            dpid=1, flows=[f_fwd], packetins=0, run_id="test", now=100.0
        )
        self.assertEqual(rows[0]["Pairflow"], 0)

    def test_cross_switch_isolation(self):
        """Flows on dpid=2 must not affect Pairflow calculation for dpid=1."""
        rows_sw1 = self.engine.extract_features_from_flows(
            dpid=1,
            flows=[_fl("10.0.0.1", "10.0.0.2")],
            packetins=0,
            run_id="test",
            now=200.0,
        )
        rows_sw2 = self.engine.extract_features_from_flows(
            dpid=2,
            flows=[_fl("10.0.0.2", "10.0.0.1")],
            packetins=0,
            run_id="test",
            now=200.0,
        )
        self.assertEqual(rows_sw1[0]["Pairflow"], 0, "No reverse on sw1 -> Pairflow must be 0")
        self.assertEqual(rows_sw2[0]["Pairflow"], 0, "No forward on sw2 -> Pairflow must be 0")

    def test_non_ip_flows_get_pairflow_zero_in_engine(self):
        """Non-IP flows (e.g. MAC only) get Pairflow=0 explicitly in extracted rows."""
        rows = self.engine.extract_features_from_flows(
            dpid=1,
            flows=[_fl_mac("aa:bb", "cc:dd"), _fl_mac("cc:dd", "aa:bb")],
            packetins=0,
            run_id="test",
            now=300.0,
        )
        self.assertEqual(rows[0]["Pairflow"], 0)
        self.assertEqual(rows[1]["Pairflow"], 0)

    def test_flows_count_and_rows_exclude_table_miss(self):
        """Priority-0 (table-miss) entries must be excluded from rows and flows count."""
        real_flows = [_fl("10.0.0.1", "10.0.0.2"), _fl("10.0.0.3", "10.0.0.4")]
        miss = _table_miss()
        # Even if passed with table-miss, engine filters priority-0
        rows = self.engine.extract_features_from_flows(
            dpid=1, flows=[real_flows[0], miss, real_flows[1]], packetins=0, run_id="test", now=100.0
        )
        self.assertEqual(len(rows), 2, "Table-miss entry should not produce a row")
        self.assertEqual(rows[0]["flows"], 2)
        self.assertEqual(rows[1]["flows"], 2)

    def test_pktrate_delta(self):
        """pktrate = delta_packets / delta_time (0 on first poll)."""
        flow = NS(
            priority=10,
            packet_count=100,
            byte_count=10000,
            duration_sec=2,
            duration_nsec=0,
            match={"in_port": 1, "ipv4_src": "10.0.0.2", "ipv4_dst": "10.0.0.100", "ip_proto": 17},
        )
        r1 = self.engine.extract_features_from_flows(
            dpid=1, flows=[flow], packetins=0, run_id="test", now=10.0
        )
        self.assertEqual(r1[0]["pktrate"], 0)

        flow.packet_count = 600  # +500 over 5 seconds
        r2 = self.engine.extract_features_from_flows(
            dpid=1, flows=[flow], packetins=0, run_id="test", now=15.0
        )
        self.assertEqual(r2[0]["pktrate"], 100)  # 500 pkts / 5 s

    def test_evict_stale_flow_stats(self):
        """Flow stats not seen for >30s are evicted from delta cache."""
        self.engine.prev_flow_stats[("k1",)] = (100.0, 10)
        self.engine.prev_flow_stats[("k2",)] = (125.0, 20)
        evicted = self.engine.evict_stale_flow_stats(now=131.0, max_age=30.0)
        self.assertEqual(evicted, 1)
        self.assertNotIn(("k1",), self.engine.prev_flow_stats)
        self.assertIn(("k2",), self.engine.prev_flow_stats)

    def test_timestamp_is_epoch_float(self):
        """Row timestamp must be a float (epoch seconds), not an ISO string."""
        flow = _fl("10.0.0.1", "10.0.0.2")
        rows = self.engine.extract_features_from_flows(
            dpid=1, flows=[flow], packetins=0, run_id="test", now=1761390600.123
        )
        self.assertIsInstance(rows[0]["timestamp"], float)
        self.assertAlmostEqual(rows[0]["timestamp"], 1761390600.123, places=2)

    def test_run_id_in_row(self):
        """run_id passed to extract must appear verbatim in each CSV row."""
        flow = _fl("10.0.0.1", "10.0.0.2")
        rows = self.engine.extract_features_from_flows(
            dpid=1, flows=[flow], packetins=0, run_id="run_07_udp_flood_mod", now=100.0
        )
        self.assertEqual(rows[0]["run_id"], "run_07_udp_flood_mod")

    # -----------------------------------------------------------------------
    # CSV / manifest writing
    # -----------------------------------------------------------------------

    def test_run_id_none_does_not_write_rows(self):
        """Do not write rows when run_id is 'none'."""
        flow = _fl("10.0.0.1", "10.0.0.2")
        rows = self.engine.extract_features_from_flows(
            dpid=1, flows=[flow], packetins=0, run_id="none", now=100.0
        )
        self.engine.write_rows_to_csv(rows)
        none_csv = os.path.join(self.tmpdir, "none.csv")
        self.assertFalse(os.path.exists(none_csv), "none.csv must not be created")

    def test_csv_written_with_header_and_row(self):
        """CSV file has exactly 2 lines (header + 1 data row) after one write."""
        rows = self.engine.extract_features_from_flows(
            dpid=1, flows=[_fl("10.0.0.1", "10.0.0.2")],
            packetins=3, run_id="write_test", now=50.0
        )
        self.engine.write_rows_to_csv(rows)

        csv_path = os.path.join(self.tmpdir, "write_test.csv")
        self.assertTrue(os.path.exists(csv_path))
        with open(csv_path, encoding="utf-8") as fh:
            lines = fh.readlines()
        self.assertEqual(len(lines), 2)

    def test_src_and_dst_ip_metadata_in_row(self):
        """src_ip and dst_ip must be present in every row as metadata, empty if absent."""
        # Case 1: IPv4 flow
        flow_ip = _fl("10.0.0.1", "10.0.0.2")
        rows_ip = self.engine.extract_features_from_flows(
            dpid=1, flows=[flow_ip], packetins=0, run_id="ip_meta_test", now=100.0
        )
        self.assertEqual(rows_ip[0]["src_ip"], "10.0.0.1")
        self.assertEqual(rows_ip[0]["dst_ip"], "10.0.0.2")
        self.assertEqual(rows_ip[0]["label"], 0, "Collector label is always 0 (comes from ground-truth manifest)")

        # Case 2: Non-IP flow (e.g. MAC only)
        flow_mac = _fl_mac("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02")
        rows_mac = self.engine.extract_features_from_flows(
            dpid=1, flows=[flow_mac], packetins=0, run_id="mac_meta_test", now=100.0
        )
        self.assertEqual(rows_mac[0]["src_ip"], "")
        self.assertEqual(rows_mac[0]["dst_ip"], "")

    def test_manifest_written_with_spec_fields_and_epoch_timestamp(self):
        """Collector metadata JSON must be named collector_meta_<run_id>.json,
        avoiding collision with orchestrator's ground-truth manifest_<run_id>.json."""
        rows = self.engine.extract_features_from_flows(
            dpid=1, flows=[_fl("10.0.0.1", "10.0.0.2")],
            packetins=0, run_id="manifest_test", now=100.0
        )
        self.engine.write_rows_to_csv(rows)

        # Reserved orchestrator manifest name must NOT be overwritten
        reserved_orchestrator_manifest = os.path.join(self.tmpdir, "manifest_manifest_test.json")
        self.assertFalse(os.path.exists(reserved_orchestrator_manifest))

        # Collector's metadata manifest must exist under collector_meta_<run_id>.json
        manifest_path = os.path.join(self.tmpdir, "collector_meta_manifest_test.json")
        self.assertTrue(os.path.exists(manifest_path))
        with open(manifest_path, encoding="utf-8") as fh:
            mf = json.load(fh)

        self.assertEqual(mf["run_id"], "manifest_test")
        self.assertEqual(mf["total_rows_written"], 1)
        self.assertEqual(mf["total_polls"], 1)
        self.assertIsInstance(
            mf["timestamp"], float,
            "Manifest timestamp must be a float (epoch seconds)"
        )
        self.assertEqual(mf["poll_interval_sec"], 5.0)
        self.assertEqual(mf["total_rows"], 1)
        self.assertIn("traffic_type", mf)
        self.assertIn("switch_dpid", mf)
        self.assertEqual(mf["features_logged"], 18)


# ===========================================================================
# Multipart buffering simulation
# ===========================================================================

class TestMultipartBuffering(unittest.TestCase):
    """Multipart FlowStats buffer simulation tests."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.engine = StatsFeatureEngine(output_dir=self.tmpdir, poll_sec=5.0)

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_multipart_buffer_accumulates_segments(self):
        """Simulate multipart FlowStats: buffer two segments, then process all at once."""
        flow_buf: dict = {}
        dpid = 1

        # Segment 1 arrives (OFPMPF_REPLY_MORE is set)
        seg1 = [_fl("10.0.0.1", "10.0.0.2")]
        flow_buf.setdefault(dpid, []).extend(seg1)

        # Segment 2 arrives (OFPMPF_REPLY_MORE is clear)
        seg2 = [_fl("10.0.0.2", "10.0.0.1")]
        flow_buf.setdefault(dpid, []).extend(seg2)
        more = False

        if not more:
            all_stats = flow_buf.pop(dpid, [])
            filtered = [f for f in all_stats if f.priority > 0]
            rows = self.engine.extract_features_from_flows(
                dpid=dpid, flows=filtered, packetins=0, run_id="mp_test", now=999.0
            )

        self.assertEqual(len(rows), 2, "Both segments must be processed together")
        self.assertEqual(rows[0]["Pairflow"], 1, "Segment-1 flow: Pairflow must be 1")
        self.assertEqual(rows[1]["Pairflow"], 1, "Segment-2 flow: Pairflow must be 1")
        self.assertNotIn(dpid, flow_buf)


# ===========================================================================
# Selftest smoke-check (runs the __main__ selftest path as a test)
# ===========================================================================

class TestSelftest(unittest.TestCase):
    """Ensure the embedded --selftest path runs without error."""

    def test_selftest_runs_without_exception(self):
        """_selftest() must complete without raising."""
        from controller.ryu_apps.stats_collector import _selftest
        _selftest()


if __name__ == "__main__":
    unittest.main()

class TestNonIpFlowMatches(unittest.TestCase):
    """Ensure learned non-IP entries do not capture IPv4 traffic."""

    def test_arp_flow_is_limited_to_arp_ethertype(self):
        class FakeParser:
            def OFPMatch(self, **kwargs):
                return kwargs

            def OFPActionOutput(self, port):
                return ("output", port)

            def OFPInstructionActions(self, instruction_type, actions):
                return (instruction_type, actions)

            def OFPFlowMod(self, **kwargs):
                return kwargs

        dp = NS(
            id=1,
            ofproto=NS(OFPP_FLOOD=0xFFFFFFFB, OFPIT_APPLY_ACTIONS=4),
            ofproto_parser=FakeParser(),
            sent=[],
        )
        dp.send_msg = dp.sent.append
        app = StatsCollectorApp.__new__(StatsCollectorApp)
        app.flow_count_per_switch = {}
        app.MATCH_PORTS = True
        app.MAX_FLOWS_PER_SWITCH = 2000
        app.poll_sec = 5

        app._install_flow(
            dp=dp,
            in_port=2,
            out_port=1,
            eth_pkt=NS(ethertype=0x0806, src="00:00:00:00:00:02", dst="00:00:00:00:00:01"),
            ip_pkt=None,
        )

        self.assertEqual(len(dp.sent), 1)
        self.assertEqual(dp.sent[0]["match"]["eth_type"], 0x0806)
        self.assertNotIn("ipv4_src", dp.sent[0]["match"])
