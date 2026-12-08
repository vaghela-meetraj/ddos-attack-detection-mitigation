"""Ryu OpenFlow 1.3 app for the interactive 6-Switch IoT Adaptive Monitoring UI.

Combines:
  - 6-switch primary-path PortStats monitoring + adaptive interval control
    (adaptive_monitoring/logic.py)
  - Real-time 18-feature LightGBM DDoS detection on edge switches s1 and s6
    (controller/ryu_apps/stats_collector.py + artifacts/models/best_model_mininet.joblib)
  - Live per-host TX rate measurement from edge switch PortStats
  - Line-rate OpenFlow DROP mitigation (mitigation/flow_rules.py)

Python 3.9 compatible. Communicates live telemetry to dashboard/server.py via
/tmp/sdn_dashboard_state.json and accepts commands via /tmp/sdn_dashboard_cmd.json.
"""
import json
import logging
import os
import resource
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

try:
    import numpy as np
except ImportError:
    np = None  # type: ignore

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from adaptive_monitoring.logic import (
    CONGESTION_THRESHOLD,
    adaptive_interval,
    fixed_interval,
    is_congested,
    threshold_interval,
)
from controller.ryu_apps.stats_collector import (
    KAGGLE_FEATURE_COLUMNS,
    StatsFeatureEngine,
)
from dashboard.topology_6sw_iot import (
    BOTTLENECK_DPID,
    BOTTLENECK_PORT,
    HOST_SPECS,
    build_primary_flow_rules,
)
from mitigation.flow_rules import (
    PROTECTED_IPS,
    clear_all_blocks,
    get_active_blocks,
    install_drop_rule,
    is_ip_blocked,
    remove_drop_rule,
)

logger = logging.getLogger("DashboardRyuApp")

CMD_PATH = "/tmp/sdn_dashboard_cmd.json"
STATE_PATH = "/tmp/sdn_dashboard_state.json"

PROTOCOL_MAP: Dict[str, int] = {
    "ICMP": 0,
    "TCP": 1,
    "UDP": 2,
    "OTHER": -1,
}

# Collapse 5-tuple micro-flows to (src_ip, dst_ip, proto) above this threshold
# so random-port floods (e.g., hping3) aggregate counters quickly for LightGBM.
EDGE_FLOW_AGG_THRESHOLD = 40

try:
    import joblib
except ImportError:
    joblib = None  # type: ignore

try:
    from ryu.base import app_manager
    from ryu.controller import ofp_event
    from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
    from ryu.lib import hub
    from ryu.lib.packet import ethernet, ipv4, packet as ryu_packet, tcp, udp
    from ryu.ofproto import ofproto_v1_3
    RYU_AVAILABLE = True
except ImportError:
    RYU_AVAILABLE = False

    class _DummyAppManager:
        class RyuApp:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                pass

    app_manager = _DummyAppManager()  # type: ignore
    ofp_event = None  # type: ignore
    CONFIG_DISPATCHER = 1
    MAIN_DISPATCHER = 2
    ofproto_v1_3 = None  # type: ignore
    hub = None  # type: ignore
    ethernet = None  # type: ignore
    ipv4 = None  # type: ignore
    tcp = None  # type: ignore
    udp = None  # type: ignore
    ryu_packet = None  # type: ignore

    def set_ev_cls(*_args: Any, **_kwargs: Any):  # type: ignore
        def _dec(fn: Any) -> Any:
            return fn
        return _dec


def _write_json_atomic(path: str, payload: Dict[str, Any]) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o666)
    except OSError:
        pass


class DashboardMonitorApp(app_manager.RyuApp):  # type: ignore
    """Adaptive OpenFlow 1.3 + LightGBM DDoS controller for 6-switch IoT topology."""

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION] if RYU_AVAILABLE else [4]

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super(DashboardMonitorApp, self).__init__(*args, **kwargs)
        self.datapaths: Dict[int, Any] = {}
        self.rules: List[Tuple[int, int, str, int]] = build_primary_flow_rules()
        self.ip_to_edge_location: Dict[str, Tuple[int, int]] = {
            str(h["ip"]): (1 if h["switch"] == "s1" else 6, int(h["port"]))
            for h in HOST_SPECS
        }
        self.edge_location_to_ip: Dict[Tuple[int, int], str] = {
            v: k for k, v in self.ip_to_edge_location.items()
        }
        self.strategy: str = "adaptive"
        self.capacity_mbps: float = 10.0
        self.interval: float = 2.0
        self.ewma: Optional[float] = None
        self.below_count: int = 0
        self.util: float = 0.0
        self.score: float = 0.0
        self.counters: Optional[int] = None
        self.counter_time: Optional[float] = None
        self.requests: int = 0
        self.replies: int = 0
        self.start_mono: float = time.monotonic()
        self.last_poll: float = 0.0
        self.last_publish: float = 0.0
        self.cpu_start: float = self._read_cpu()
        self._last_cmd_seq: int = -1
        self.flagged_reasons: Dict[str, str] = {}
        self.host_tx_mbps: Dict[str, float] = {str(h["ip"]): 0.0 for h in HOST_SPECS}
        self._edge_port_rx_prev: Dict[Tuple[int, int], Tuple[int, float]] = {}

        # ML detection & FlowStats extraction engine
        self.engine = StatsFeatureEngine(output_dir="/tmp")
        self._flow_buf: Dict[int, List[Any]] = {}
        self._flow_count_per_dp: Dict[int, int] = {}
        self.model: Any = None
        self.threshold: float = 0.5
        self._load_ml_model()

        if RYU_AVAILABLE and hub is not None:
            hub.spawn(self.poll_loop)

    def _load_ml_model(self) -> None:
        if joblib is None:
            return
        candidates = [
            os.path.join(ROOT, "artifacts/models/best_model_mininet.joblib"),
            os.path.join(ROOT, "artifacts/mininet/best_model_mininet.joblib"),
        ]
        meta_candidates = [
            os.path.join(ROOT, "artifacts/models/best_model_mininet_meta.json"),
            os.path.join(ROOT, "artifacts/mininet/best_model_mininet_meta.json"),
        ]
        mpath = next((p for p in candidates if os.path.isfile(p)), None)
        metapath = next((p for p in meta_candidates if os.path.isfile(p)), None)
        if mpath:
            try:
                self.model = joblib.load(mpath)
                if metapath:
                    with open(metapath, "r", encoding="utf-8") as fh:
                        self.threshold = float(json.load(fh).get("threshold", 0.5))
                logger.info("Loaded LightGBM model (%s, threshold=%.3f)", mpath, self.threshold)
            except Exception as exc:
                logger.warning("Could not load LightGBM model %s: %s", mpath, exc)

    @staticmethod
    def _read_cpu() -> float:
        u = resource.getrusage(resource.RUSAGE_SELF)
        return float(u.ru_utime + u.ru_stime)

    def add_flow(
        self,
        datapath: Any,
        priority: int,
        match: Any,
        actions: List[Any],
        idle_timeout: int = 0,
    ) -> None:
        parser = datapath.ofproto_parser
        ofp = datapath.ofproto
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        datapath.send_msg(
            parser.OFPFlowMod(
                datapath=datapath,
                priority=priority,
                match=match,
                instructions=inst,
                idle_timeout=idle_timeout,
            )
        )

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER) if RYU_AVAILABLE else (lambda f: f)
    def switch_features(self, event: Any) -> None:
        dp = event.msg.datapath
        self.datapaths[dp.id] = dp
        parser = dp.ofproto_parser
        ofp = dp.ofproto

        if dp.id in (1, 6):
            self.add_flow(
                dp, 0, parser.OFPMatch(),
                [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)],
            )
            for dpid, in_port, dst, out_port in self.rules:
                if dpid == dp.id:
                    self.add_flow(
                        dp, 100,
                        parser.OFPMatch(in_port=in_port, eth_type=0x0806, arp_tpa=dst),
                        [parser.OFPActionOutput(out_port)],
                    )
        else:
            self.add_flow(dp, 0, parser.OFPMatch(), [])
            for dpid, in_port, dst, out_port in self.rules:
                if dpid == dp.id:
                    self.add_flow(
                        dp, 100,
                        parser.OFPMatch(in_port=in_port, eth_type=0x0800, ipv4_dst=dst),
                        [parser.OFPActionOutput(out_port)],
                    )
                    self.add_flow(
                        dp, 100,
                        parser.OFPMatch(in_port=in_port, eth_type=0x0806, arp_tpa=dst),
                        [parser.OFPActionOutput(out_port)],
                    )
        logger.info("Switch ready dpid=%s", dp.id)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, CONFIG_DISPATCHER]) if RYU_AVAILABLE else (lambda f: f)
    def state_change(self, event: Any) -> None:
        if event.state == MAIN_DISPATCHER:
            self.datapaths[event.datapath.id] = event.datapath
        else:
            self.datapaths.pop(event.datapath.id, None)

    def _resolve_out_port(self, dpid: int, dst_ip: str) -> Optional[int]:
        loc = self.ip_to_edge_location.get(dst_ip)
        if loc is None:
            return None
        target_dpid, target_port = loc
        if dpid == target_dpid:
            return target_port
        return 7 if dpid == 1 else (4 if dpid == 6 else None)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER) if RYU_AVAILABLE else (lambda f: f)
    def packet_in_handler(self, event: Any) -> None:
        if not RYU_AVAILABLE or ryu_packet is None:
            return
        msg = event.msg
        dp = msg.datapath
        dpid = dp.id
        parser = dp.ofproto_parser
        in_port = msg.match.get("in_port")

        pkt = ryu_packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None:
            return
        ip_hdr = pkt.get_protocol(ipv4.ipv4)
        if ip_hdr is None:
            return

        if is_ip_blocked(ip_hdr.src):
            return

        self.engine.increment_packetin()
        out_port = self._resolve_out_port(dpid, ip_hdr.dst)
        if out_port is None:
            return

        match_kwargs: Dict[str, Any] = {
            "in_port": in_port,
            "eth_type": 0x0800,
            "ipv4_src": ip_hdr.src,
            "ipv4_dst": ip_hdr.dst,
            "ip_proto": ip_hdr.proto,
        }
        if self._flow_count_per_dp.get(dpid, 0) <= EDGE_FLOW_AGG_THRESHOLD:
            if ip_hdr.proto == 6:
                t_pkt = pkt.get_protocol(tcp.tcp)
                if t_pkt is not None:
                    match_kwargs["tcp_src"] = t_pkt.src_port
                    match_kwargs["tcp_dst"] = t_pkt.dst_port
            elif ip_hdr.proto == 17:
                u_pkt = pkt.get_protocol(udp.udp)
                if u_pkt is not None:
                    match_kwargs["udp_src"] = u_pkt.src_port
                    match_kwargs["udp_dst"] = u_pkt.dst_port

        self._flow_count_per_dp[dpid] = self._flow_count_per_dp.get(dpid, 0) + 1
        match = parser.OFPMatch(**match_kwargs)
        actions = [parser.OFPActionOutput(out_port)]
        self.add_flow(dp, 10, match, actions, idle_timeout=20)
        data = msg.data if msg.buffer_id == dp.ofproto.OFP_NO_BUFFER else None
        dp.send_msg(
            parser.OFPPacketOut(
                datapath=dp,
                buffer_id=msg.buffer_id,
                in_port=in_port,
                actions=actions,
                data=data,
            )
        )

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER) if RYU_AVAILABLE else (lambda f: f)
    def port_reply(self, event: Any) -> None:
        now = time.time()
        dpid = event.msg.datapath.id
        cap_bps = max(1000.0, self.capacity_mbps * 1_000_000.0)
        for stat in event.msg.body:
            if stat.port_no > 0xEF00:
                continue
            self.engine.update_port_stats(dpid, stat.port_no, stat.tx_bytes, stat.rx_bytes, now=now)

            # Track per-host TX rate using ingress rx_bytes on edge switches s1 and s6
            host_ip = self.edge_location_to_ip.get((dpid, stat.port_no))
            if host_ip is not None:
                prev = self._edge_port_rx_prev.get((dpid, stat.port_no))
                if prev is not None and now > prev[1]:
                    delta_rx = max(0, int(stat.rx_bytes) - prev[0])
                    mbps = round((delta_rx * 8.0) / (now - prev[1]) / 1_000_000.0, 3)
                    self.host_tx_mbps[host_ip] = 0.0 if is_ip_blocked(host_ip) else mbps
                self._edge_port_rx_prev[(dpid, stat.port_no)] = (int(stat.rx_bytes), now)

            if dpid == BOTTLENECK_DPID and stat.port_no == BOTTLENECK_PORT:
                current = int(stat.rx_bytes + stat.tx_bytes)
                if self.counters is not None and self.counter_time is not None and now > self.counter_time:
                    delta = max(0, current - self.counters)
                    self.util = min(2.0, delta * 8.0 / (now - self.counter_time) / cap_bps)
                self.counters = current
                self.counter_time = now
        self.replies += 1

    def _extract_feature_vector(self, row: Dict[str, Any]) -> List[float]:
        vec: List[float] = []
        for col in KAGGLE_FEATURE_COLUMNS:
            val = row.get(col, 0)
            if col == "Protocol":
                val = PROTOCOL_MAP.get(str(val).upper(), -1)
            try:
                vec.append(float(val))
            except (TypeError, ValueError):
                vec.append(0.0)
        return vec

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER) if RYU_AVAILABLE else (lambda f: f)
    def flow_stats_reply(self, event: Any) -> None:
        msg = event.msg
        dp = msg.datapath
        dpid = dp.id
        self._flow_buf.setdefault(dpid, []).extend(msg.body)
        if msg.flags & dp.ofproto.OFPMPF_REPLY_MORE:
            return
        all_stats = self._flow_buf.pop(dpid, [])
        self.replies += 1
        if dpid not in (1, 6):
            return

        flows = [s for s in all_stats if 0 < getattr(s, "priority", 1) < 100]
        self._flow_count_per_dp[dpid] = len(flows)
        if not flows or self.model is None:
            return

        packetins = self.engine.get_and_reset_packetins()
        rows = self.engine.extract_features_from_flows(
            dpid=dpid, flows=flows, packetins=packetins, run_id="none", now=time.time(), label=0
        )

        newly_flagged = False
        for row in rows:
            src_ip = str(row.get("src_ip", "")).strip()
            if not src_ip or src_ip in PROTECTED_IPS or is_ip_blocked(src_ip):
                continue
            pktcount = int(row.get("pktcount", 0) or 0)
            pktrate = int(row.get("pktrate", 0) or 0)
            tot_kbps = float(row.get("tot_kbps") or 0.0)
            # Volumetric flood guard: prevent single-packet/low-rate benign chatter false-flagging
            if pktcount < 25 and pktrate < 50:
                continue
            vec = self._extract_feature_vector(row)
            X = np.array([vec], dtype=float) if np is not None else [vec]
            prob = float(self.model.predict_proba(X)[0, 1])
            if prob >= self.threshold:
                proto = str(row.get("Protocol", "DDoS"))
                reason = "%s Flood flagged by LightGBM (p=%.3f) -> DROP" % (proto, prob)
                target_dpid = (self.ip_to_edge_location.get(src_ip) or (dpid, 1))[0]
                target_dp = self.datapaths.get(target_dpid) or dp
                install_drop_rule(target_dp, src_ip, priority=65535, idle_timeout=60, hard_timeout=120)
                self.flagged_reasons[src_ip] = reason
                self.host_tx_mbps[src_ip] = 0.0
                newly_flagged = True
        if newly_flagged and RYU_AVAILABLE:
            self._publish_state()

    def _publish_state(self, elapsed: Optional[float] = None) -> None:
        if elapsed is None:
            elapsed = max(0.0, time.monotonic() - self.start_mono)
        cpu_sec = max(0.0, self._read_cpu() - self.cpu_start)
        _write_json_atomic(STATE_PATH, {
            "elapsed_sec": round(elapsed, 3),
            "strategy": self.strategy,
            "utilization": round(self.util, 5),
            "congested": is_congested(self.util, CONGESTION_THRESHOLD),
            "poll_interval_sec": round(self.interval, 4),
            "score": round(self.score, 4),
            "stats_requests": self.requests,
            "stats_replies": self.replies,
            "total_messages": self.requests + self.replies,
            "cpu_seconds": round(cpu_sec, 5),
            "switches_connected": sorted(list(self.datapaths.keys())),
            "blocked_ips": dict(self.flagged_reasons),
            "host_tx_mbps": dict(self.host_tx_mbps),
            "ack_seq": self._last_cmd_seq,
        })

    def apply_command(self, cmd: Dict[str, Any]) -> None:
        """Process strategy change, reset, or block/unblock command from dashboard."""
        seq = int(cmd.get("seq", -1))
        if seq == self._last_cmd_seq:
            return
        self._last_cmd_seq = seq

        action = str(cmd.get("action", ""))
        if "strategy" in cmd and cmd["strategy"]:
            self.strategy = str(cmd["strategy"])
            if self.strategy == "fixed_0.5":
                self.interval = 0.5
            elif self.strategy == "fixed_1":
                self.interval = 1.0
            elif self.strategy in ("fixed_2", "threshold", "adaptive"):
                self.interval = 2.0

        if action == "reset":
            for ip in list(get_active_blocks().keys()):
                for dp in list(self.datapaths.values()):
                    remove_drop_rule(dp, ip)
            clear_all_blocks()
            self.flagged_reasons.clear()
            for k in self.host_tx_mbps:
                self.host_tx_mbps[k] = 0.0
            self.requests = 0
            self.replies = 0
            self.ewma = None
            self.below_count = 0
            self.score = 0.0
            self.util = 0.0
            self.counters = None
            self.counter_time = None
            self.start_mono = time.monotonic()
            self.last_poll = 0.0
            self.last_publish = 0.0
            self.cpu_start = self._read_cpu()
        elif action == "flag_ip":
            ip = str(cmd.get("ip", "")).strip()
            reason = str(cmd.get("reason", "Flagged DDoS / Anomaly"))
            if ip and ip not in PROTECTED_IPS and not is_ip_blocked(ip):
                target_dpid = (self.ip_to_edge_location.get(ip) or (1, 1))[0]
                dp = self.datapaths.get(target_dpid) or self.datapaths.get(1)
                if dp is not None:
                    install_drop_rule(dp, ip, priority=65535, idle_timeout=60, hard_timeout=120)
                self.flagged_reasons[ip] = reason
                self.host_tx_mbps[ip] = 0.0
        elif action == "unblock_ip":
            ip = str(cmd.get("ip", "")).strip()
            if ip:
                for dp in list(self.datapaths.values()):
                    remove_drop_rule(dp, ip)
                self.flagged_reasons.pop(ip, None)
        if RYU_AVAILABLE:
            self._publish_state()

    def _sync_cmd_file(self) -> None:
        if not os.path.isfile(CMD_PATH):
            return
        try:
            with open(CMD_PATH, "r", encoding="utf-8") as fh:
                cmd = json.load(fh)
            if isinstance(cmd, dict):
                self.apply_command(cmd)
        except (OSError, ValueError):
            pass

    def _choose_next_interval(self, dt: float) -> float:
        if self.strategy == "fixed_0.5":
            self.score = 0.0
            return fixed_interval(0.5)
        if self.strategy == "fixed_1":
            self.score = 0.0
            return fixed_interval(1.0)
        if self.strategy == "fixed_2":
            self.score = 0.0
            return fixed_interval(2.0)
        if self.strategy == "threshold":
            iv, self.below_count = threshold_interval(self.util, self.interval, self.below_count)
            self.score = 1.0 if iv <= 0.5 else 0.0
            return iv
        iv, self.ewma, self.score = adaptive_interval(self.util, self.ewma, dt)
        return iv

    def poll_loop(self) -> None:
        while True:
            try:
                self._sync_cmd_file()
                elapsed = time.monotonic() - self.start_mono
                if elapsed - self.last_poll >= self.interval:
                    for dp in list(self.datapaths.values()):
                        try:
                            dp.send_msg(dp.ofproto_parser.OFPPortStatsRequest(dp, 0, dp.ofproto.OFPP_ANY))
                            self.requests += 1
                            if dp.id in (1, 6) and self.model is not None:
                                dp.send_msg(dp.ofproto_parser.OFPFlowStatsRequest(dp))
                                self.requests += 1
                        except Exception:
                            pass
                    dt = max(0.001, elapsed - self.last_poll)
                    self.interval = self._choose_next_interval(dt)
                    self.last_poll = elapsed
                    self.last_publish = elapsed
                    self._publish_state(elapsed)
                elif elapsed - self.last_publish >= 0.45:
                    self.last_publish = elapsed
                    self._publish_state(elapsed)
            except Exception as exc:
                logger.error("DashboardMonitorApp poll error: %s", exc)
            hub.sleep(0.15)
