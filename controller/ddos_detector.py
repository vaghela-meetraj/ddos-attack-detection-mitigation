#!/usr/bin/env python3
"""
Ryu OpenFlow 1.3 SDN Application: Real-Time ML-Based DDoS Detection & Mitigation
with Adaptive SDN Monitoring on the IoT Edge Topology.
Loads the champion Mininet-trained LightGBM model, dynamically adapts its
polling interval (adaptive / threshold / fixed) using OpenFlow signals, and
pushes proactive OpenFlow DROP rules to switch s1.
Python 3.9 compatible.
"""

import csv
from datetime import datetime, timezone
import json
import logging
import os
import resource
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import yaml

# Ensure root is in sys.path
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from adaptive_monitoring.logic import (
    adaptive_interval,
    fixed_interval,
    threshold_interval,
)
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
    remove_drop_rule,
)

IOT_ADM_CONFIG_PATH: str = "/tmp/iot_adm_config.json"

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


def load_adaptive_config(root_dir: str = ROOT) -> Dict[str, Any]:
    """Load adaptive monitoring parameters from configs/config.yaml."""
    defaults: Dict[str, Any] = {
        "strategy": "adaptive",
        "min_interval_sec": 0.25,
        "max_interval_sec": 2.0,
        "ref_capacity_mbps": 10.0,
        "packetin_scale": 50.0,
        "flow_scale": 200.0,
        "ewma_alpha": 0.5,
        "results_dir": "artifacts/iot_adaptive",
    }
    cfg_path = os.path.join(root_dir, "configs", "config.yaml")
    if os.path.isfile(cfg_path):
        try:
            with open(cfg_path, "r", encoding="utf-8") as fh:
                loaded = yaml.safe_load(fh) or {}
            defaults.update(loaded.get("adaptive_monitoring", {}) or {})
        except Exception as exc:
            logger.warning("Failed to load adaptive_monitoring config: %s", exc)
    return defaults


def compute_iot_urgency_signal(
    rows: List[Dict[str, Any]],
    packetins: int,
    n_flows: int,
    attacks_in_poll: int = 0,
    ref_capacity_mbps: float = 10.0,
    packetin_scale: float = 50.0,
    flow_scale: float = 200.0,
) -> Tuple[float, float, float, float]:
    """Compute normalized [0, 1] switch stress signal from OpenFlow telemetry.

    Excludes flows involving already-blocked attacker IPs (src or dst) and idle
    stale table entries (dur > 2s with zero packet rate) so post-mitigation
    stress relaxes instead of staying pinned until OpenFlow idle_timeout expiry.

    Returns (signal, port_util, packetin_stress, flow_stress).
    """
    max_kbps = 0.0
    effective_flows = 0
    for row in rows:
        raw_kbps = row.get("tot_kbps", 0.0)
        try:
            val = float(raw_kbps) if raw_kbps != "" and raw_kbps is not None else 0.0
        except (ValueError, TypeError):
            val = 0.0
        if val > max_kbps:
            max_kbps = val

        src_ip = str(row.get("src_ip", "")).strip()
        dst_ip = str(row.get("dst_ip", "")).strip()
        if (src_ip and is_ip_blocked(src_ip)) or (dst_ip and is_ip_blocked(dst_ip)):
            continue

        if ("dur" in row) or ("pktrate" in row):
            try:
                dur = float(row.get("dur", 0) or 0)
            except (ValueError, TypeError):
                dur = 0.0
            try:
                pktrate = float(row.get("pktrate", 0) or 0)
            except (ValueError, TypeError):
                pktrate = 0.0
            if dur > 2.0 and pktrate <= 0.0:
                continue

        effective_flows += 1

    if not rows:
        effective_flows = max(0, int(n_flows))

    port_util = min(1.0, max(0.0, max_kbps / max(0.001, ref_capacity_mbps * 1000.0)))
    packetin_stress = min(1.0, max(0.0, float(packetins) / max(1.0, packetin_scale)))
    flow_stress = min(1.0, max(0.0, float(effective_flows) / max(1.0, flow_scale)))
    attack_boost = 1.0 if attacks_in_poll > 0 else 0.0
    signal = min(1.0, max(port_util, packetin_stress, flow_stress, attack_boost))
    return signal, port_util, packetin_stress, flow_stress


def choose_iot_poll_interval(
    strategy: str,
    signal: float,
    current_interval: float,
    previous_ewma: Optional[float],
    elapsed_sec: float,
    below_count: int,
    min_interval: float = 0.25,
    max_interval: float = 2.0,
    ewma_alpha: float = 0.5,
) -> Tuple[float, Optional[float], float, int]:
    """Select next polling interval for IoT switch monitoring.

    Returns (next_interval, ewma, score, below_count).
    """
    if strategy == "fixed_5":
        return fixed_interval(5.0), previous_ewma, signal, 0
    if strategy == "fixed_2":
        return fixed_interval(2.0), previous_ewma, signal, 0
    if strategy == "fixed_1":
        return fixed_interval(1.0), previous_ewma, signal, 0
    if strategy == "fixed_0.5":
        return fixed_interval(0.5), previous_ewma, signal, 0
    if strategy == "threshold":
        next_iv, next_below = threshold_interval(
            signal,
            current_interval,
            below_count,
            fast_interval=max(min_interval, 0.5),
            slow_interval=max_interval,
        )
        return next_iv, previous_ewma, signal, next_below

    next_iv, new_ewma, score = adaptive_interval(
        utilization=signal,
        previous_ewma=previous_ewma,
        elapsed_sec=elapsed_sec,
        alpha=ewma_alpha,
        min_interval=min_interval,
        max_interval=max_interval,
    )
    return next_iv, new_ewma, score, 0

def compute_ground_truth_label(
    attack_scenario: str,
    src_ip: str,
    elapsed_sec: float,
    attacker_ip: Optional[str],
    attack_start_sec: float = 15.0,
    attack_end_sec: float = 35.0,
) -> int:
    """Label flow observation 1 iff from scenario attacker IP inside attack window."""
    if str(attack_scenario).lower() == "benign" or not attacker_ip:
        return 0
    if src_ip != attacker_ip:
        return 0
    if attack_start_sec <= elapsed_sec <= attack_end_sec:
        return 1
    return 0


def _extract_flow_ports(flow: Any) -> Tuple[int, int]:
    """Extract (src_port, dst_port) from an OpenFlow FlowStats match."""
    sig = flow_signature_5tuple(getattr(flow, "match", {}))
    if sig is None:
        return 0, 0
    return int(sig[2]), int(sig[3])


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
        self._iot_ready: bool = False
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
        self.skipped_counts: Dict[str, int] = {
            "non_ip": 0,
            "protected_ip": 0,
            "already_blocked": 0,
            "volumetric_guard": 0,
        }
        self.last_alert_time: Dict[str, float] = {}
        self.mitigation_events: List[Dict[str, Any]] = []

        # Adaptive monitoring configuration & state
        self.adm_cfg: Dict[str, Any] = load_adaptive_config(ROOT)
        self.monitor_strategy: str = os.environ.get(
            "IOT_MONITOR_STRATEGY", str(self.adm_cfg.get("strategy", "adaptive"))
        )
        self.min_interval_sec: float = float(self.adm_cfg.get("min_interval_sec", 0.25))
        self.max_interval_sec: float = float(self.adm_cfg.get("max_interval_sec", 2.0))
        self.ref_capacity_mbps: float = float(self.adm_cfg.get("ref_capacity_mbps", 10.0))
        self.packetin_scale: float = float(self.adm_cfg.get("packetin_scale", 50.0))
        self.flow_scale: float = float(self.adm_cfg.get("flow_scale", 200.0))
        self.ewma_alpha: float = float(self.adm_cfg.get("ewma_alpha", 0.5))
        self.adm_results_root: str = os.path.join(
            ROOT, str(self.adm_cfg.get("results_dir", "artifacts/iot_adaptive"))
        )

        self._ewma: Optional[float] = None
        self._last_score: float = 0.0
        self._below_count: int = 0
        self._last_poll_mono: float = time.monotonic()
        self.poll_sec = self._initial_interval_for(self.monitor_strategy)

        # Managed experiment handshake state (/tmp/iot_adm_config.json)
        self._iot_run_id: Optional[str] = None
        self._iot_run_start_mono: float = time.monotonic()
        self._iot_cpu_start: float = self._read_cpu_seconds()
        self._iot_poll_count: int = 0
        self._iot_intervals: List[float] = []
        self._iot_csv_path: Optional[str] = None
        self._iot_summary_path: Optional[str] = None
        self._iot_flow_pred_csv_path: Optional[str] = None
        self._iot_log_flows: bool = False
        self._iot_disable_mitigation: bool = False
        self._iot_predictions_logged: int = 0
        self._iot_attack_scenario: str = "benign"
        self._iot_attacker_ip: Optional[str] = None
        self._iot_attack_start_sec: float = 15.0
        self._iot_attack_end_sec: float = 35.0
        self._last_adm_mtime: Optional[float] = None
        self._cached_adm_cfg: Optional[Dict[str, Any]] = None
        self._iot_ready = True

        logger.info(
            "IoT Monitoring Strategy=%s (min=%.2fs, max=%.2fs, initial_poll=%.2fs)",
            self.monitor_strategy,
            self.min_interval_sec,
            self.max_interval_sec,
            self.poll_sec,
        )

    @staticmethod
    def _read_cpu_seconds() -> float:
        usage = resource.getrusage(resource.RUSAGE_SELF)
        return float(usage.ru_utime + usage.ru_stime)

    def _initial_interval_for(self, strategy: str) -> float:
        if strategy == "fixed_5":
            return 5.0
        if strategy == "fixed_1":
            return 1.0
        if strategy == "fixed_0.5":
            return 0.5
        return self.max_interval_sec

    def _load_runtime_adm_config(self) -> Optional[Dict[str, Any]]:
        if not os.path.isfile(IOT_ADM_CONFIG_PATH):
            return None
        try:
            mtime = os.path.getmtime(IOT_ADM_CONFIG_PATH)
            if getattr(self, "_last_adm_mtime", None) == mtime and getattr(self, "_cached_adm_cfg", None) is not None:
                return self._cached_adm_cfg
            with open(IOT_ADM_CONFIG_PATH, "r", encoding="utf-8") as fh:
                cfg = json.load(fh)
            self._last_adm_mtime = mtime
            self._cached_adm_cfg = cfg
            return cfg
        except (OSError, ValueError):
            return None

    def _begin_iot_run(self, cfg: Dict[str, Any]) -> None:
        """Reset counters, switch blocks, and CSV logs for a new managed IoT run."""
        self._iot_run_id = str(cfg["run_id"])
        self.monitor_strategy = str(cfg.get("strategy", self.monitor_strategy))
        self.poll_sec = self._initial_interval_for(self.monitor_strategy)
        self._ewma = None
        self._last_score = 0.0
        self._below_count = 0
        self._last_poll_mono = float(cfg.get("start_mono", time.monotonic()))
        self._iot_run_start_mono = self._last_poll_mono
        self._iot_cpu_start = self._read_cpu_seconds()
        self._iot_poll_count = 0
        self._iot_intervals = []
        self.mitigation_events = []
        self.last_alert_time = {}
        self.total_attacks_detected = 0
        self.total_flows_inspected = 0
        self.skipped_counts = {
            "non_ip": 0,
            "protected_ip": 0,
            "already_blocked": 0,
            "volumetric_guard": 0,
        }
        self._iot_predictions_logged = 0
        self.stats_requests_sent = 0
        self.stats_replies_received = 0
        self.engine.prev_flow_stats.clear()
        self.engine.port_stats_cache.clear()
        self.engine.packetin_counter = 0

        # Clear active drop rules from previous run cleanly
        for blocked_ip in list(get_active_blocks().keys()):
            for dp in list(self.datapaths.values()):
                remove_drop_rule(dp, blocked_ip)
        clear_all_blocks()

        results_root = str(cfg.get("results_root") or self.adm_results_root)
        if not os.path.isabs(results_root):
            results_root = os.path.abspath(os.path.join(ROOT, results_root))
        run_dir = os.path.join(results_root, self._iot_run_id)
        os.makedirs(run_dir, exist_ok=True)
        try:
            os.chmod(results_root, 0o777)
            os.chmod(run_dir, 0o777)
        except OSError:
            pass

        self._iot_log_flows = bool(cfg.get("log_flow_predictions", False))
        self._iot_disable_mitigation = bool(cfg.get("disable_mitigation", False))
        self._iot_attack_scenario = str(cfg.get("attack_type", "benign"))
        att_ip = cfg.get("attacker_ip")
        self._iot_attacker_ip = str(att_ip) if att_ip else None
        self._iot_attack_start_sec = float(cfg.get("attack_start_sec", 15.0))
        self._iot_attack_end_sec = float(cfg.get("attack_end_sec", 35.0))

        self._iot_csv_path = os.path.join(run_dir, "controller_samples.csv")
        self._iot_summary_path = os.path.join(run_dir, "controller_summary.json")
        self._iot_flow_pred_csv_path = (
            os.path.join(run_dir, "flow_predictions.csv") if self._iot_log_flows else None
        )
        with open(self._iot_csv_path, "w", newline="", encoding="utf-8") as fh:
            csv.writer(fh).writerow([
                "timestamp_utc",
                "elapsed_sec",
                "strategy",
                "active_flows",
                "packetins",
                "urgency_signal",
                "port_util",
                "packetin_stress",
                "flow_stress",
                "score",
                "poll_interval_sec",
                "attacks_in_poll",
                "stats_requests",
                "stats_replies",
                "total_messages",
                "cpu_seconds",
            ])
        try:
            os.chmod(self._iot_csv_path, 0o666)
        except OSError:
            pass
        if self._iot_flow_pred_csv_path:
            with open(self._iot_flow_pred_csv_path, "w", newline="", encoding="utf-8") as pfh:
                csv.writer(pfh).writerow([
                    "strategy",
                    "attack_scenario",
                    "elapsed_sec",
                    "src_ip",
                    "dst_ip",
                    "protocol",
                    "src_port",
                    "dst_port",
                    "ground_truth",
                    "prediction_probability",
                    "predicted_class",
                ])
            try:
                os.chmod(self._iot_flow_pred_csv_path, 0o666)
            except OSError:
                pass
        logger.info(
            "Managed IoT run started: %s (strategy=%s, poll=%.2fs)",
            self._iot_run_id,
            self.monitor_strategy,
            self.poll_sec,
        )

    def _before_poll_cycle(self) -> bool:
        """Respect /tmp/iot_adm_config.json standby/warmup when managed by runner."""
        if not getattr(self, "_iot_ready", False):
            return False
        cfg = self._load_runtime_adm_config()
        if cfg is None:
            self._iot_run_id = None
            return True

        status = cfg.get("status")
        rid = cfg.get("run_id")
        if status == "running" and rid:
            if rid != self._iot_run_id:
                self._begin_iot_run(cfg)
            return True

        self._iot_run_id = None
        return False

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

    def inspect_and_mitigate_flows(
        self,
        dpid: int,
        rows: List[Dict[str, Any]],
        dp: Any,
        flow_ports: Optional[List[Tuple[int, int]]] = None,
    ) -> None:
        """Run ML inference on each switch flow entry and trigger mitigation if attack."""
        if not self.model or not rows:
            return

        now = time.time()
        pred_log_rows: List[List[Any]] = []
        poll_elapsed = round(max(0.0, time.monotonic() - self._iot_run_start_mono), 3)

        for idx, row in enumerate(rows):
            self.total_flows_inspected += 1
            src_ip = str(row.get("src_ip", "")).strip()
            dst_ip = str(row.get("dst_ip", "")).strip()

            # Skip non-IP or empty flows
            if not src_ip or not dst_ip or src_ip == "None" or dst_ip == "None":
                self.skipped_counts["non_ip"] += 1
                continue

            # Never block protected core infrastructure (e.g. gateway/server 10.0.0.100)
            if src_ip in PROTECTED_IPS:
                self.skipped_counts["protected_ip"] += 1
                continue

            # Don't re-alert if recently blocked
            if is_ip_blocked(src_ip):
                self.skipped_counts["already_blocked"] += 1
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
                self.skipped_counts["volumetric_guard"] += 1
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

            proto = str(row.get("Protocol", "UNKNOWN"))
            if self._iot_log_flows and self._iot_flow_pred_csv_path:
                src_port, dst_port = (
                    flow_ports[idx]
                    if flow_ports is not None and idx < len(flow_ports)
                    else (0, 0)
                )
                gt_label = compute_ground_truth_label(
                    attack_scenario=self._iot_attack_scenario,
                    src_ip=src_ip,
                    elapsed_sec=poll_elapsed,
                    attacker_ip=self._iot_attacker_ip,
                    attack_start_sec=self._iot_attack_start_sec,
                    attack_end_sec=self._iot_attack_end_sec,
                )
                pred_log_rows.append([
                    self.monitor_strategy,
                    self._iot_attack_scenario,
                    poll_elapsed,
                    src_ip,
                    dst_ip,
                    proto,
                    src_port,
                    dst_port,
                    gt_label,
                    round(prob_attack, 6),
                    1 if is_attack else 0,
                ])

            if is_attack:
                detect_perf = time.perf_counter()
                self.total_attacks_detected += 1

                if self._iot_disable_mitigation:
                    if src_ip not in self.last_alert_time:
                        self.last_alert_time[src_ip] = now
                        logger.warning(
                            "\n[ALERT][DETECTION-ONLY] DDoS attack detected by ML model (DROP disabled)\n"
                            "  Attacker IP : %s\n"
                            "  Victim IP   : %s\n"
                            "  Protocol    : %s\n"
                            "  Packet Rate : %d pkts/s (Total: %d pkts)\n"
                            "  Bandwidth   : %.2f kbps\n"
                            "  Confidence  : %.2f%%\n",
                            src_ip, dst_ip, proto, pktrate, pktcount, tot_kbps, prob_attack * 100.0
                        )
                        self.mitigation_events.append({
                            "elapsed_sec": round(time.monotonic() - self._iot_run_start_mono, 3),
                            "epoch_ts": now,
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "protocol": proto,
                            "confidence": round(prob_attack, 4),
                            "pktcount": pktcount,
                            "pktrate": pktrate,
                            "tot_kbps": tot_kbps,
                            "mitigation_latency_ms": 0.0,
                            "mitigated": False,
                        })
                else:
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
                    mitigation_latency_ms = round((time.perf_counter() - detect_perf) * 1000.0, 4)
                    if success:
                        logger.info(
                            "[MITIGATION] IP %s blocked at line rate on Switch %s (rule_install=%.3f ms)",
                            src_ip, dpid, mitigation_latency_ms
                        )
                        self.mitigation_events.append({
                            "elapsed_sec": round(time.monotonic() - self._iot_run_start_mono, 3),
                            "epoch_ts": now,
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "protocol": proto,
                            "confidence": round(prob_attack, 4),
                            "pktcount": pktcount,
                            "pktrate": pktrate,
                            "tot_kbps": tot_kbps,
                            "mitigation_latency_ms": mitigation_latency_ms,
                            "mitigated": True,
                        })

        if pred_log_rows and self._iot_flow_pred_csv_path:
            try:
                with open(self._iot_flow_pred_csv_path, "a", newline="", encoding="utf-8") as pfh:
                    csv.writer(pfh).writerows(pred_log_rows)
                self._iot_predictions_logged += len(pred_log_rows)
            except OSError as exc:
                logger.error("Failed appending flow_predictions.csv: %s", exc)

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
        self.stats_replies_received += 1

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
            flow_ports = [_extract_flow_ports(f) for f in flows]
            self.inspect_and_mitigate_flows(dpid=dpid, rows=rows, dp=dp, flow_ports=flow_ports)
        attacks_in_poll = self.total_attacks_detected - attacks_before

        # Adapt polling interval using OpenFlow switch stress + ML attack feedback
        now_mono = time.monotonic()
        elapsed_since_last = max(0.001, now_mono - self._last_poll_mono)
        self._last_poll_mono = now_mono

        signal, port_util, pktin_stress, flow_stress = compute_iot_urgency_signal(
            rows=rows,
            packetins=packetins,
            n_flows=len(flows),
            attacks_in_poll=attacks_in_poll,
            ref_capacity_mbps=self.ref_capacity_mbps,
            packetin_scale=self.packetin_scale,
            flow_scale=self.flow_scale,
        )
        next_interval, new_ewma, score, new_below = choose_iot_poll_interval(
            strategy=self.monitor_strategy,
            signal=signal,
            current_interval=self.poll_sec,
            previous_ewma=self._ewma,
            elapsed_sec=elapsed_since_last,
            below_count=self._below_count,
            min_interval=self.min_interval_sec,
            max_interval=self.max_interval_sec,
            ewma_alpha=self.ewma_alpha,
        )
        self.poll_sec = next_interval
        self._ewma = new_ewma
        self._last_score = score
        self._below_count = new_below

        # Persist managed experiment sample and summary
        if self._iot_run_id and self._iot_csv_path:
            self._iot_poll_count += 1
            self._iot_intervals.append(next_interval)
            cpu_sec = max(0.0, self._read_cpu_seconds() - self._iot_cpu_start)
            run_elapsed = round(now_mono - self._iot_run_start_mono, 3)
            total_msgs = self.stats_requests_sent + self.stats_replies_received
            try:
                with open(self._iot_csv_path, "a", newline="", encoding="utf-8") as fh:
                    csv.writer(fh).writerow([
                        datetime.now(timezone.utc).isoformat(),
                        run_elapsed,
                        self.monitor_strategy,
                        len(flows),
                        packetins,
                        round(signal, 5),
                        round(port_util, 5),
                        round(pktin_stress, 5),
                        round(flow_stress, 5),
                        round(score, 5),
                        round(next_interval, 4),
                        attacks_in_poll,
                        self.stats_requests_sent,
                        self.stats_replies_received,
                        total_msgs,
                        round(cpu_sec, 5),
                    ])
                if self._iot_summary_path:
                    summary = {
                        "run_id": self._iot_run_id,
                        "strategy": self.monitor_strategy,
                        "poll_count": self._iot_poll_count,
                        "avg_poll_interval_sec": round(
                            sum(self._iot_intervals) / max(1, len(self._iot_intervals)), 4
                        ),
                        "stats_requests": self.stats_requests_sent,
                        "stats_replies": self.stats_replies_received,
                        "total_messages": total_msgs,
                        "cpu_seconds": round(cpu_sec, 5),
                        "total_attacks_detected": self.total_attacks_detected,
                        "total_flows_inspected": self.total_flows_inspected,
                        "disable_mitigation": self._iot_disable_mitigation,
                        "predictions_logged": self._iot_predictions_logged,
                        "skipped_counts": dict(self.skipped_counts),
                        "blocked_ips": sorted(list(get_active_blocks().keys())),
                        "mitigation_events": self.mitigation_events,
                    }
                    with open(self._iot_summary_path, "w", encoding="utf-8") as sfh:
                        json.dump(summary, sfh, indent=2)
                    os.chmod(self._iot_summary_path, 0o666)
            except OSError as exc:
                logger.error("Failed writing IoT adaptive telemetry: %s", exc)

        # Periodic status when traffic is normal
        if attacks_in_poll == 0:
            now_str = time.strftime("%H:%M:%S")
            logger.info(
                "[%s] Switch s%s: %d active flows, strategy=%s, signal=%.2f, next_poll=%.2fs",
                now_str, dpid, len(flows), self.monitor_strategy, signal, self.poll_sec
            )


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

