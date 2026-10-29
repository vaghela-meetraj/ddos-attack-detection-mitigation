#!/usr/bin/env python3
"""
Ryu OpenFlow 1.3 SDN Application: Real-Time ML-Based DDoS Detection & Mitigation.
Loads the champion Mininet-trained LightGBM model, runs real-time flow inference
every 5-second polling cycle, and pushes proactive OpenFlow DROP rules to switch s1.
Python 3.9 compatible.
"""

import json
import logging
import os
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np

# Ensure root is in sys.path
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from controller.ryu_apps.stats_collector import (
    KAGGLE_FEATURE_COLUMNS,
    StatsCollectorApp,
    StatsFeatureEngine,
    flow_signature_5tuple,
    read_run_id,
)
from mitigation.flow_rules import (
    PROTECTED_IPS,
    clear_all_blocks,
    get_active_blocks,
    install_drop_rule,
    is_ip_blocked,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [DDoSDetector] %(message)s"
)
logger = logging.getLogger("DDoSDetector")

# Silence noisy packet-by-packet learning switch logging from base collector
logging.getLogger("RyuStatsCollector").setLevel(logging.WARNING)

# Protocol mapping conforming to preprocess_mininet / preprocess_kaggle
PROTOCOL_MAP: Dict[str, int] = {
    "ICMP": 0,
    "TCP": 1,
    "UDP": 2,
    "OTHER": -1,
}

# Ryu event decorators / dispatcher stubs (fallback when Ryu is not in runtime)
try:
    from ryu.controller import ofp_event
    from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
    from ryu.lib import hub
    from ryu.ofproto import ofproto_v1_3
    RYU_PRESENT = True
except ImportError:
    RYU_PRESENT = False

    def set_ev_cls(*args: Any, **kwargs: Any):  # type: ignore
        def decorator(func):  # type: ignore
            return func
        return decorator

    CONFIG_DISPATCHER = 1
    MAIN_DISPATCHER = 2
    ofproto_v1_3 = None  # type: ignore
    ofp_event = None  # type: ignore
    hub = None  # type: ignore


class LiveDDoSDetectorApp(StatsCollectorApp):
    """
    Ryu OpenFlow 1.3 Application extending StatsCollectorApp with
    real-time ML inference and line-rate automated attack mitigation.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super(LiveDDoSDetectorApp, self).__init__(*args, **kwargs)
        self.name = "LiveDDoSDetectorApp"

        # Model paths
        model_paths = [
            os.path.join(ROOT, "artifacts/models/best_model_mininet.joblib"),
            os.path.join(ROOT, "artifacts/mininet/best_model_mininet.joblib"),
            os.path.join(ROOT, "artifacts/kaggle/best_model.joblib"),
        ]
        meta_paths = [
            os.path.join(ROOT, "artifacts/models/best_model_mininet_meta.json"),
            os.path.join(ROOT, "artifacts/mininet/best_model_mininet_meta.json"),
            os.path.join(ROOT, "artifacts/kaggle/best_model_meta.json"),
        ]

        self.model_path = next((p for p in model_paths if os.path.isfile(p)), None)
        self.meta_path = next((p for p in meta_paths if os.path.isfile(p)), None)

        if not self.model_path:
            logger.error("No model artifact found! Checked: %s", model_paths)
            self.model = None
            self.threshold = 0.5
        else:
            logger.info("Loading ML champion model from: %s", self.model_path)
            self.model = joblib.load(self.model_path)
            self.threshold = 0.5
            if self.meta_path and os.path.isfile(self.meta_path):
                with open(self.meta_path, "r", encoding="utf-8") as f:
                    meta = json.load(f)
                    self.threshold = float(meta.get("threshold", 0.5))
            logger.info("Model loaded successfully. Classification threshold = %.3f", self.threshold)

        # Statistics & Detection history
        self.total_attacks_detected: int = 0
        self.total_flows_inspected: int = 0
        self.last_alert_time: Dict[str, float] = {}

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER) if RYU_PRESENT else (lambda f: f)
    def packet_in_handler(self, ev: Any) -> None:
        """Inspect PacketIn. If source IP is already blocked, drop immediately."""
        msg = ev.msg
        dp = msg.datapath
        dpid = dp.id

        # Fast drop check for already blocked attacker IPs
        try:
            from ryu.lib.packet import ethernet, ipv4, packet
            pkt = packet.Packet(msg.data)
            ip_hdr = pkt.get_protocol(ipv4.ipv4)
            if ip_hdr and is_ip_blocked(ip_hdr.src):
                logger.debug("PacketIn dropped: IP %s is currently blocked", ip_hdr.src)
                return
        except Exception:
            pass

        # Fall back to base learning switch logic
        super(LiveDDoSDetectorApp, self).packet_in_handler(ev)

    def extract_feature_vector(self, row: Dict[str, Any]) -> List[float]:
        """Convert a flow stat row into the exact 18-feature vector for LightGBM."""
        vector: List[float] = []
        for col in KAGGLE_FEATURE_COLUMNS:
            val = row.get(col, 0)
            if col == "Protocol":
                # Convert string protocol to encoded integer
                val = PROTOCOL_MAP.get(str(val).upper(), -1)
            try:
                vector.append(float(val))
            except (ValueError, TypeError):
                vector.append(0.0)
        return vector

    def inspect_and_mitigate_flows(self, dpid: int, rows: List[Dict[str, Any]], dp: Any) -> None:
        """Run ML inference on each switch flow entry and trigger mitigation if attack."""
        if not self.model or not rows:
            return

        now = time.time()
        for row in rows:
            self.total_flows_inspected += 1
            src_ip = str(row.get("src_ip", "")).strip()
            dst_ip = str(row.get("dst_ip", "")).strip()

            # Skip non-IP or empty flows
            if not src_ip or not dst_ip or src_ip == "None" or dst_ip == "None":
                continue

            # Never block protected core infrastructure (e.g. gateway/server 10.0.0.100)
            if src_ip in PROTECTED_IPS:
                continue

            # Don't re-alert if recently blocked
            if is_ip_blocked(src_ip):
                continue

            # Safe extraction of traffic volume counters
            try:
                pktcount = int(row.get("pktcount", 0) or 0)
            except (ValueError, TypeError):
                pktcount = 0
            try:
                pktrate = int(row.get("pktrate", 0) or 0)
            except (ValueError, TypeError):
                pktrate = 0
            raw_kbps = row.get("tot_kbps", 0.0)
            try:
                tot_kbps = float(raw_kbps) if raw_kbps != "" and raw_kbps is not None else 0.0
            except (ValueError, TypeError):
                tot_kbps = 0.0

            # Volumetric / Flood Guard:
            # A DDoS attack by definition is an overwhelming flood of traffic.
            # Normal network discovery (e.g. Mininet 'pingall') generates 1 or 2 ICMP echo packets.
            # Single-packet or low-rate exchanges cannot physically cause a denial of service.
            if pktcount < 5 and pktrate < 15 and tot_kbps < 20.0:
                continue

            # Build feature vector
            feat_vector = self.extract_feature_vector(row)
            X = np.array([feat_vector], dtype=float)

            # Predict
            prob_attack = 0.0
            if hasattr(self.model, "predict_proba"):
                prob_attack = float(self.model.predict_proba(X)[0, 1])
                is_attack = (prob_attack >= self.threshold)
            else:
                pred = int(self.model.predict(X)[0])
                is_attack = (pred == 1)
                prob_attack = 1.0 if is_attack else 0.0

            if is_attack:
                self.total_attacks_detected += 1
                proto = row.get("Protocol", "UNKNOWN")

                logger.warning(
                    "\n[ALERT] DDoS attack detected by ML model\n"
                    "  Attacker IP : %s\n"
                    "  Victim IP   : %s\n"
                    "  Protocol    : %s\n"
                    "  Packet Rate : %d pkts/s (Total: %d pkts)\n"
                    "  Bandwidth   : %.2f kbps\n"
                    "  Confidence  : %.2f%%\n"
                    "  Mitigation  : Installing OpenFlow DROP rule on Switch %s\n",
                    src_ip, dst_ip, proto, pktrate, pktcount, tot_kbps, prob_attack * 100.0, dpid
                )

                # Execute line-rate mitigation
                success = install_drop_rule(
                    datapath=dp,
                    src_ip=src_ip,
                    priority=65535,
                    idle_timeout=60,
                    hard_timeout=120
                )
                if success:
                    logger.info("[MITIGATION] IP %s blocked at line rate on Switch %s", src_ip, dpid)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER) if RYU_PRESENT else (lambda f: f)
    def flow_stats_reply_handler(self, ev: Any) -> None:
        """Buffer multipart FlowStats replies; run ML detection once complete."""
        msg = ev.msg
        dp = msg.datapath
        dpid = dp.id

        # Accumulate this segment into the per-datapath buffer
        self._flow_buf.setdefault(dpid, []).extend(msg.body)

        # Wait until all multipart segments are received
        if msg.flags & dp.ofproto.OFPMPF_REPLY_MORE:
            return

        # All segments received — pop the buffer
        all_stats = self._flow_buf.pop(dpid, [])

        # Filter out priority-0 (table-miss) rules and priority-65535 (our DROP rules)
        flows = [s for s in all_stats if 0 < getattr(s, "priority", 1) < 65535]
        self.flow_count_per_switch[dpid] = len(flows)

        # Check if run_id is active for data logging
        run_id = read_run_id()
        packetins = self.engine.get_and_reset_packetins() if hasattr(self.engine, "get_and_reset_packetins") else 0
        now = time.time()

        rows = self.engine.extract_features_from_flows(
            dpid=dpid,
            flows=flows,
            packetins=packetins,
            run_id=run_id if run_id != "none" else "live_detection",
            now=now,
            label=0
        )

        # Write to CSV only if active collection run
        if run_id != "none" and rows:
            self.engine.write_rows_to_csv(rows)

        # Run live detection & mitigation on the extracted active flow rows
        attacks_before = self.total_attacks_detected
        if rows:
            self.inspect_and_mitigate_flows(dpid=dpid, rows=rows, dp=dp)
        attacks_in_poll = self.total_attacks_detected - attacks_before

        # Periodic status when traffic is normal
        if attacks_in_poll == 0:
            now_str = time.strftime("%H:%M:%S")
            logger.info("[%s] Switch s%s: %d active flows, traffic normal", now_str, dpid, len(flows))


# Selftest / CLI demonstration when executed directly
def run_selftest() -> None:
    """Validate model loading, feature extraction, and mock mitigation offline."""
    print("LiveDDoSDetector offline selftest")
    app = LiveDDoSDetectorApp()
    assert app.model is not None, "Champion model must be loadable"
    print(f"Model loaded: {app.model_path}")
    print(f"Classification threshold: {app.threshold}")

    # Create dummy flow row
    sample_flow = {
        "pktcount": 1500,
        "bytecount": 96000,
        "dur": 10,
        "dur_nsec": 50000000,
        "tot_dur": 10050000000.0,
        "flows": 12,
        "packetins": 40,
        "pktperflow": 125,
        "byteperflow": 8000,
        "pktrate": 300,
        "Pairflow": 1,
        "Protocol": "TCP",
        "port_no": 1,
        "tx_bytes": 100000,
        "rx_bytes": 100000,
        "tx_kbps": 250,
        "rx_kbps": 250,
        "tot_kbps": 500,
        "src_ip": "10.0.0.11",
        "dst_ip": "10.0.0.100"
    }

    vec = app.extract_feature_vector(sample_flow)
    assert len(vec) == 18, f"Expected 18 features, got {len(vec)}"
    print(f"Feature vector extracted: {len(vec)} features")

    class MockDatapath:
        id = 1
        def send_msg(self, msg):
            pass

    app.inspect_and_mitigate_flows(dpid=1, rows=[sample_flow], dp=MockDatapath())
    assert is_ip_blocked("10.0.0.11"), "Attack flow must be blocked"
    print("Attack flow mitigation verified")

    # Test ping flow protection
    clear_all_blocks()
    ping_flow = {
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
        "dst_ip": "10.0.0.11"
    }
    app.inspect_and_mitigate_flows(dpid=1, rows=[ping_flow], dp=MockDatapath())
    assert not is_ip_blocked("10.0.0.1"), "Ping flow must not be blocked"
    print("Benign ping protection verified")

    # Test protected IP protection
    server_flow = dict(sample_flow)
    server_flow["src_ip"] = "10.0.0.100"
    app.inspect_and_mitigate_flows(dpid=1, rows=[server_flow], dp=MockDatapath())
    assert not is_ip_blocked("10.0.0.100"), "Server IP 10.0.0.100 must never be blocked"
    print("Server IP whitelist protection verified")

    print("Selftest complete: all checks passed")


if __name__ == "__main__":
    run_selftest()

