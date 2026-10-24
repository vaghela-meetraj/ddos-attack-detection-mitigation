#!/usr/bin/env python3
"""
OpenFlow 1.3 Switch Statistics Collector for Ryu SDN Controller.
Extracts 18 runtime features matching configs/feature_schema_kaggle.json
for live DDoS detection and train/serve skew evaluation.
"""

import csv
import json
import logging
import os
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

# Set up structured logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s"
)
logger = logging.getLogger("RyuStatsCollector")

# Feature columns conforming strictly to configs/feature_schema_kaggle.json
KAGGLE_FEATURE_COLUMNS = [
    "pktcount",
    "bytecount",
    "dur",
    "dur_nsec",
    "tot_dur",
    "flows",
    "packetins",
    "pktperflow",
    "byteperflow",
    "pktrate",
    "Pairflow",
    "Protocol",
    "port_no",
    "tx_bytes",
    "rx_bytes",
    "tx_kbps",
    "rx_kbps",
    "tot_kbps"
]

METADATA_COLUMNS = ["timestamp", "datapath_id", "run_id", "label"]
ALL_COLUMNS = KAGGLE_FEATURE_COLUMNS + METADATA_COLUMNS


def get_match_field(match: Any, field_name: str, default: Any = None) -> Any:
    """Helper to safely retrieve a field from an OpenFlow match structure."""
    if hasattr(match, "get"):
        return match.get(field_name, default)
    if hasattr(match, field_name):
        return getattr(match, field_name)
    try:
        return match[field_name]
    except (KeyError, TypeError, IndexError):
        return default


def proto_to_str(ip_proto: Optional[int]) -> str:
    """Map numeric IP protocol number to standardized protocol string."""
    if ip_proto == 6:
        return "TCP"
    if ip_proto == 17:
        return "UDP"
    if ip_proto == 1:
        return "ICMP"
    return "OTHER"


class StatsFeatureEngine:
    """
    Pure Python feature engineering engine.
    Extracts the 18 Kaggle-compatible network features from switch flow and port statistics.
    Independent of Ryu runtime to enable deterministic unit testing and offline replay.
    """

    def __init__(self, run_id: str = "run_default", output_dir: str = "data/real_mininet"):
        self.run_id: str = run_id
        self.output_dir: str = output_dir
        self.packetin_counter: int = 0
        
        # Cache for previous flow stats: flow_key -> (timestamp, packet_count, byte_count)
        self.prev_flow_stats: Dict[Tuple, Tuple[float, int, int]] = {}
        
        # Cache for previous port stats: (dpid, port_no) -> (timestamp, tx_bytes, rx_bytes, tx_kbps, rx_kbps, tot_kbps)
        self.port_stats_cache: Dict[Tuple[int, int], Dict[str, Any]] = {}
        
        self.total_rows_written: int = 0
        self.total_polls: int = 0
        self.csv_path: str = os.path.join(self.output_dir, f"{self.run_id}.csv")
        self.manifest_path: str = os.path.join(self.output_dir, f"manifest_{self.run_id}.json")
        self._initialized_csv: bool = False

    def increment_packetin(self, count: int = 1) -> None:
        """Increment the windowed PacketIn counter."""
        self.packetin_counter += count

    def get_and_reset_packetins(self) -> int:
        """Atomically read and reset the windowed PacketIn counter."""
        val = self.packetin_counter
        self.packetin_counter = 0
        return val

    def update_port_stats(self, dpid: int, port_no: int, tx_bytes: int, rx_bytes: int, now: Optional[float] = None) -> Dict[str, Any]:
        """Update port stats cache and compute instantaneous bandwidth rates."""
        if now is None:
            now = time.time()
            
        key = (dpid, port_no)
        prev = self.port_stats_cache.get(key)
        
        if prev is not None:
            delta_t = max(0.001, now - prev["timestamp"])
            delta_tx = max(0, tx_bytes - prev["tx_bytes"])
            delta_rx = max(0, rx_bytes - prev["rx_bytes"])
            
            tx_kbps = int((delta_tx * 8) / (delta_t * 1000))
            rx_kbps = round((delta_rx * 8) / (delta_t * 1000), 2)
            tot_kbps = round(float(tx_kbps) + float(rx_kbps), 2)
        else:
            tx_kbps = 0
            rx_kbps = 0.0
            tot_kbps = 0.0

        stats = {
            "timestamp": now,
            "port_no": port_no,
            "tx_bytes": tx_bytes,
            "rx_bytes": rx_bytes,
            "tx_kbps": tx_kbps,
            "rx_kbps": rx_kbps,
            "tot_kbps": tot_kbps
        }
        self.port_stats_cache[key] = stats
        return stats

    def get_port_stats(self, dpid: int, port_no: int) -> Dict[str, Any]:
        """Retrieve latest port statistics or return safe default zeroes."""
        return self.port_stats_cache.get((dpid, port_no), {
            "tx_bytes": 0,
            "rx_bytes": 0,
            "tx_kbps": 0,
            "rx_kbps": 0.0,
            "tot_kbps": 0.0
        })

    def extract_features_from_flows(
        self,
        dpid: int,
        flows: List[Any],
        packetins: int,
        now: Optional[float] = None,
        label: int = 0
    ) -> List[Dict[str, Any]]:
        """
        Extract the 18 Kaggle features for each active flow on the switch.
        Calculates rates, bidirectional Pairflow presence, and port throughput.
        """
        if now is None:
            now = time.time()

        total_flows = len(flows)
        results: List[Dict[str, Any]] = []

        # Build reverse lookup index for Pairflow detection
        # Match signatures: (src_ip, dst_ip, src_port, dst_port, proto)
        flow_signatures = set()
        parsed_flows = []

        for flow in flows:
            match = getattr(flow, "match", {})
            in_port = get_match_field(match, "in_port", 1)
            ip_proto = get_match_field(match, "ip_proto", 0)
            ipv4_src = get_match_field(match, "ipv4_src", "")
            ipv4_dst = get_match_field(match, "ipv4_dst", "")
            tp_src = get_match_field(match, "tcp_src") or get_match_field(match, "udp_src", 0)
            tp_dst = get_match_field(match, "tcp_dst") or get_match_field(match, "udp_dst", 0)

            sig = (ipv4_src, ipv4_dst, tp_src, tp_dst, ip_proto)
            flow_signatures.add(sig)

            parsed_flows.append({
                "flow": flow,
                "in_port": in_port,
                "ip_proto": ip_proto,
                "ipv4_src": ipv4_src,
                "ipv4_dst": ipv4_dst,
                "tp_src": tp_src,
                "tp_dst": tp_dst,
                "sig": sig
            })

        for item in parsed_flows:
            flow = item["flow"]
            in_port = int(item["in_port"])
            ip_proto = item["ip_proto"]
            ipv4_src = item["ipv4_src"]
            ipv4_dst = item["ipv4_dst"]
            tp_src = item["tp_src"]
            tp_dst = item["tp_dst"]

            packet_count = int(getattr(flow, "packet_count", 0))
            byte_count = int(getattr(flow, "byte_count", 0))
            dur = int(getattr(flow, "duration_sec", 0))
            dur_nsec = int(getattr(flow, "duration_nsec", 0))
            tot_dur = round(float(dur) + (float(dur_nsec) / 1e9), 6)

            # Pairflow: checks if complementary reverse flow exists
            reverse_sig = (ipv4_dst, ipv4_src, tp_dst, tp_src, ip_proto)
            has_pair = 1 if (ipv4_src and ipv4_dst and reverse_sig in flow_signatures) else 0

            # Compute packet rate via delta caching
            flow_key = (dpid, in_port, ip_proto, ipv4_src, ipv4_dst, tp_src, tp_dst)
            prev = self.prev_flow_stats.get(flow_key)

            if prev is not None:
                delta_t = max(0.001, now - prev[0])
                delta_pkts = max(0, packet_count - prev[1])
                pktrate = int(delta_pkts / delta_t)
            else:
                pktrate = 0

            self.prev_flow_stats[flow_key] = (now, packet_count, byte_count)

            # Ratios per flow
            pktperflow = int(packet_count / max(1, total_flows))
            byteperflow = int(byte_count / max(1, total_flows))

            # Retrieve associated port stats
            port_stats = self.get_port_stats(dpid, in_port)

            row: Dict[str, Any] = {
                "pktcount": packet_count,
                "bytecount": byte_count,
                "dur": dur,
                "dur_nsec": dur_nsec,
                "tot_dur": tot_dur,
                "flows": total_flows,
                "packetins": packetins,
                "pktperflow": pktperflow,
                "byteperflow": byteperflow,
                "pktrate": pktrate,
                "Pairflow": has_pair,
                "Protocol": proto_to_str(ip_proto),
                "port_no": in_port,
                "tx_bytes": int(port_stats["tx_bytes"]),
                "rx_bytes": int(port_stats["rx_bytes"]),
                "tx_kbps": int(port_stats["tx_kbps"]),
                "rx_kbps": float(port_stats["rx_kbps"]),
                "tot_kbps": float(port_stats["tot_kbps"]),
                # Metadata
                "timestamp": round(now, 3),
                "datapath_id": str(dpid),
                "run_id": self.run_id,
                "label": label
            }
            results.append(row)

        return results

    def write_rows_to_csv(self, rows: List[Dict[str, Any]]) -> None:
        """Write extracted rows to live CSV file, adding headers if needed."""
        if not rows:
            return

        os.makedirs(self.output_dir, exist_ok=True)
        file_exists = os.path.exists(self.csv_path) and os.path.getsize(self.csv_path) > 0

        with open(self.csv_path, mode="a", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=ALL_COLUMNS)
            if not file_exists:
                writer.writeheader()
            for row in rows:
                writer.writerow(row)

        self.total_rows_written += len(rows)
        self.total_polls += 1
        self._update_manifest()

    def _update_manifest(self) -> None:
        """Persist or update run metadata manifest JSON."""
        manifest_data = {
            "run_id": self.run_id,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "total_polls": self.total_polls,
            "total_rows_written": self.total_rows_written,
            "csv_path": self.csv_path,
            "feature_columns": KAGGLE_FEATURE_COLUMNS,
            "schema_compliant": True
        }
        try:
            with open(self.manifest_path, "w", encoding="utf-8") as f:
                json.dump(manifest_data, f, indent=2)
        except Exception as e:
            logger.error("Failed to write manifest: %s", e)


# ==============================================================================
# Ryu OpenFlow 1.3 Controller Application Wrapper
# ==============================================================================

# Provide fallback stubs if Ryu is not installed in the execution environment
try:
    from ryu.base import app_manager
    from ryu.controller import ofp_event
    from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
    from ryu.lib import hub
    from ryu.ofproto import ofproto_v1_3
    RYU_AVAILABLE = True
except ImportError:
    RYU_AVAILABLE = False

    class _AppManagerStub:
        class RyuApp:
            def __init__(self, *args, **kwargs):
                pass
    app_manager = _AppManagerStub()

    def set_ev_cls(*args, **kwargs):
        def decorator(func):
            return func
        return decorator

    CONFIG_DISPATCHER = 1
    MAIN_DISPATCHER = 2
    ofproto_v1_3 = None
    hub = None
    ofp_event = None


class StatsCollectorApp(app_manager.RyuApp):
    """
    Ryu OpenFlow 1.3 Application that polls switches and logs runtime stats.
    """
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION] if RYU_AVAILABLE and ofproto_v1_3 else []

    def __init__(self, *args, **kwargs):
        super(StatsCollectorApp, self).__init__(*args, **kwargs)
        self.name = "StatsCollectorApp"
        
        # Runtime settings
        self.poll_interval: float = float(os.environ.get("POLL_INTERVAL_SEC", 5.0))
        self.run_id: str = os.environ.get("RUN_ID", "run_sanity")
        self.target_dpid: Optional[int] = None
        self.datapaths: Dict[int, Any] = {}
        self.mac_to_port: Dict[int, Dict[str, int]] = {}

        self.engine = StatsFeatureEngine(run_id=self.run_id)
        self.monitor_thread = None

        if RYU_AVAILABLE and hub is not None:
            self.monitor_thread = hub.spawn(self._monitor_loop)
            logger.info("StatsCollectorApp initialized. Polling interval: %s s, Run ID: %s", self.poll_interval, self.run_id)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER) if RYU_AVAILABLE else lambda f: f
    def switch_features_handler(self, ev: Any) -> None:
        """Install default table-miss entry to forward unmatched packets to controller."""
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        self.datapaths[datapath.id] = datapath

        # Match everything (table-miss)
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=0,
            match=match,
            instructions=inst
        )
        datapath.send_msg(mod)
        logger.info("Installed table-miss flow rule on DPID: %s", datapath.id)

    def _monitor_loop(self) -> None:
        """Periodic green-thread loop sending FlowStats and PortStats requests."""
        while True:
            for dp in list(self.datapaths.values()):
                self._send_stats_request(dp)
            if hub is not None:
                hub.sleep(self.poll_interval)

    def _send_stats_request(self, datapath: Any) -> None:
        """Send asynchronous stats requests to the switch."""
        parser = datapath.ofproto_parser
        # Request flow stats
        req_flow = parser.OFPFlowStatsRequest(datapath)
        datapath.send_msg(req_flow)

        # Request port stats
        ofproto = datapath.ofproto
        req_port = parser.OFPPortStatsRequest(datapath, 0, ofproto.OFPP_ANY)
        datapath.send_msg(req_port)

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER) if RYU_AVAILABLE else lambda f: f
    def port_stats_reply_handler(self, ev: Any) -> None:
        """Handle port stats reply and update cached bandwidth statistics."""
        msg = ev.msg
        dpid = msg.datapath.id
        now = time.time()

        for stat in msg.body:
            # Skip special internal ports
            if stat.port_no > 1000:
                continue
            self.engine.update_port_stats(
                dpid=dpid,
                port_no=stat.port_no,
                tx_bytes=stat.tx_bytes,
                rx_bytes=stat.rx_bytes,
                now=now
            )

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER) if RYU_AVAILABLE else lambda f: f
    def flow_stats_reply_handler(self, ev: Any) -> None:
        """Process switch flow statistics, derive features, and log to CSV."""
        msg = ev.msg
        dpid = msg.datapath.id
        now = time.time()

        # Atomically pop windowed packet-in events
        packetins = self.engine.get_and_reset_packetins()

        # Extract 18 Kaggle features
        rows = self.engine.extract_features_from_flows(
            dpid=dpid,
            flows=msg.body,
            packetins=packetins,
            now=now,
            label=int(os.environ.get("CURRENT_LABEL", 0))
        )

        if rows:
            self.engine.write_rows_to_csv(rows)
            logger.info("Logged %d flow rows for DPID %s [Total Rows: %d]", len(rows), dpid, self.engine.total_rows_written)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER) if RYU_AVAILABLE else lambda f: f
    def packet_in_handler(self, ev: Any) -> None:
        """Handle incoming packets, increment packetins counter, and learn MACs."""
        self.engine.increment_packetin(1)
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match.get("in_port", 1) if hasattr(msg.match, "get") else 1

        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})

        # Parse ethernet header safely
        try:
            from ryu.lib.packet import ethernet, packet
            pkt = packet.Packet(msg.data)
            eth = pkt.get_protocols(ethernet.ethernet)[0]
            src = eth.src
            dst = eth.dst
            
            # Learn MAC address
            self.mac_to_port[dpid][src] = in_port
            out_port = self.mac_to_port[dpid].get(dst, ofproto.OFPP_FLOOD)
            actions = [parser.OFPActionOutput(out_port)]

            # Install flow rule if destination port is learned
            if out_port != ofproto.OFPP_FLOOD:
                match = parser.OFPMatch(in_port=in_port, eth_dst=dst)
                inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
                mod = parser.OFPFlowMod(
                    datapath=datapath,
                    priority=1,
                    match=match,
                    instructions=inst,
                    idle_timeout=20,
                    hard_timeout=100
                )
                datapath.send_msg(mod)

            # Send packet out
            data = None
            if msg.buffer_id == ofproto.OFP_NO_BUFFER:
                data = msg.data

            out = parser.OFPPacketOut(
                datapath=datapath,
                buffer_id=msg.buffer_id,
                in_port=in_port,
                actions=actions,
                data=data
            )
            datapath.send_msg(out)
        except Exception:
            # Fallback simple flood
            actions = [parser.OFPActionOutput(ofproto.OFPP_FLOOD)]
            out = parser.OFPPacketOut(
                datapath=datapath,
                buffer_id=msg.buffer_id,
                in_port=in_port,
                actions=actions,
                data=msg.data
            )
            datapath.send_msg(out)


if __name__ == "__main__":
    logger.info("StatsCollectorApp module loaded. Run with: ryu-manager controller/ryu_apps/stats_collector.py")
