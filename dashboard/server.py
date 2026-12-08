#!/usr/bin/env python3
"""Interactive Web Dashboard Backend for 6-Switch IoT Adaptive SDN Monitoring.

Supports:
  1. Simulation mode (--simulate, default on Windows/macOS or non-root): runs an
     in-memory SDN controller using adaptive_monitoring/logic.py formulas so faculty
     can visualize topology, host-to-host traffic, burst/ramp patterns, DDoS
     attacks, and ACTIVE -> INACTIVE host flagging anywhere.
  2. Live Mininet + Ryu mode (--live, Ubuntu VM with sudo): boots Demo6SwitchIoTTopo
     against ryu-manager dashboard/ryu_demo_app.py on port 6653, executes real
     iperf3/ping/hping3 processes in host namespaces, and installs real OpenFlow
     DROP rules on switch s1.

Python 3.9 compatible. Uses Python stdlib only for HTTP serving (no extra pip deps).
"""
import argparse
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
import subprocess
import sys
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Tuple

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
from dashboard.topology_6sw_iot import (
    ALTERNATE_SWITCH_LINKS,
    BOTTLENECK_IFACE,
    HOST_SPECS,
    PRIMARY_SWITCH_LINKS,
    Demo6SwitchIoTTopo,
)
from mitigation.flow_rules import PROTECTED_IPS

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [Dashboard] %(message)s",
)
logger = logging.getLogger("Dashboard")

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
CMD_PATH = "/tmp/sdn_dashboard_cmd.json"
STATE_PATH = "/tmp/sdn_dashboard_state.json"

VALID_STRATEGIES = ("fixed_0.5", "fixed_1", "fixed_2", "threshold", "adaptive")


def _now_hms() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%S")


class DashboardEngine:
    """Thread-safe state coordinator for simulation and live Mininet/Ryu modes."""

    def __init__(self, live: bool = False, capacity_mbps: float = 10.0) -> None:
        self.live = live
        self.capacity_mbps = float(capacity_mbps)
        self.lock = threading.RLock()
        self.stop_event = threading.Event()

        # Controller state
        self.strategy: str = "adaptive"
        self.poll_interval_sec: float = 2.0
        self.ewma: Optional[float] = None
        self.below_count: int = 0
        self.score: float = 0.0
        self.utilization: float = 0.0
        self.congested: bool = False
        self.stats_requests: int = 0
        self.stats_replies: int = 0
        self.total_messages: int = 0
        self.avg_rtt_ms: float = 21.4
        self.packet_loss_pct: float = 0.0
        self.cpu_seconds: float = 0.0
        self.start_mono: float = time.monotonic()
        self.last_poll_mono: float = self.start_mono
        self._cmd_seq: int = 0

        # Active pattern / attack / flows
        self.active_pattern: Optional[str] = None
        self.pattern_start_mono: float = 0.0
        self.pattern_duration_sec: float = 30.0
        self.active_flows: List[Dict[str, Any]] = []
        self.timeline: Deque[Dict[str, Any]] = deque(maxlen=120)
        self.events: Deque[Dict[str, Any]] = deque(maxlen=60)

        # Host status map keyed by name
        self.hosts: Dict[str, Dict[str, Any]] = {}
        self._init_hosts()

        # Live Mininet handles
        self.net: Any = None
        self._live_handles: List[Any] = []
        self._last_tx_bytes: Optional[int] = None
        self._last_tx_mono: Optional[float] = None

        self._worker_thread: Optional[threading.Thread] = None
        self._log_event(
            "info",
            "Dashboard initialized in %s mode (6 switches, %d hosts, capacity=%.1f Mbps)"
            % ("LIVE MININET+RYU" if self.live else "SIMULATION", len(self.hosts), self.capacity_mbps),
        )

    def _init_hosts(self) -> None:
        self.hosts.clear()
        for spec in HOST_SPECS:
            self.hosts[spec["name"]] = {
                "name": spec["name"],
                "ip": spec["ip"],
                "mac": spec["mac"],
                "switch": spec["switch"],
                "port": spec["port"],
                "role": spec["role"],
                "kind": spec["kind"],
                "protected": spec["ip"] in PROTECTED_IPS,
                "active": True,
                "status": "ACTIVE",
                "flagged": False,
                "flag_reason": "",
                "flagged_at": None,
                "tx_mbps": 0.0,
            }

    def _host_by_name_or_ip(self, key: str) -> Optional[Dict[str, Any]]:
        if key in self.hosts:
            return self.hosts[key]
        for h in self.hosts.values():
            if h["ip"] == key:
                return h
        return None

    def _log_event(self, level: str, message: str) -> None:
        self.events.appendleft({
            "time": _now_hms(),
            "elapsed_sec": round(max(0.0, time.monotonic() - self.start_mono), 1),
            "level": level,
            "message": message,
        })

    def _write_ryu_cmd(self, payload: Dict[str, Any]) -> None:
        if not self.live:
            return
        self._cmd_seq += 1
        data = dict(payload)
        data["seq"] = self._cmd_seq
        try:
            tmp = CMD_PATH + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(data, fh)
            os.replace(tmp, CMD_PATH)
        except OSError as exc:
            logger.warning("Failed writing Ryu command file: %s", exc)

    # ------------------------------------------------------------------
    # Live Mininet lifecycle
    # ------------------------------------------------------------------
    def start(self) -> None:
        if self.live:
            self._start_live_mininet()
        self._worker_thread = threading.Thread(target=self._run_loop, daemon=True)
        self._worker_thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        if self._worker_thread is not None:
            self._worker_thread.join(timeout=2.0)
        if self.live:
            self._stop_live_mininet()

    def _clean_live_system(self) -> None:
        for proc in ("iperf3", "ping", "hping3"):
            try:
                subprocess.run(["killall", "-9", proc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception:
                pass
        for i in range(1, 7):
            try:
                subprocess.run(["ovs-vsctl", "--if-exists", "del-br", "s%d" % i], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception:
                pass

    def _start_live_mininet(self) -> None:
        from mininet.link import TCLink
        from mininet.net import Mininet
        from mininet.node import RemoteController

        self._clean_live_system()
        topo = Demo6SwitchIoTTopo(bw_mbps=self.capacity_mbps)
        self.net = Mininet(topo=topo, controller=None, link=TCLink, autoSetMacs=True, build=False)
        self.net.addController("c0", controller=RemoteController, ip="127.0.0.1", port=6653)
        self.net.build()
        self.net.start()
        self.net.staticArp()
        time.sleep(2.5)
        for hname in self.hosts:
            self.net.get(hname).cmd("ip link set lo up")
        # Start iPerf3 servers on s6 destinations (h3 & h_server)
        for dst_name in ("h3", "h_server"):
            node = self.net.get(dst_name)
            for port in ("5201", "5202", "5203"):
                self._live_handles.append(
                    node.popen(["iperf3", "-s", "-p", port], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                )
        self._write_ryu_cmd({"action": "reset", "strategy": self.strategy})
        self._log_event("info", "Mininet 6-switch IoT topology connected to Ryu (127.0.0.1:6653)")

    def _stop_live_mininet(self) -> None:
        for h in self._live_handles:
            try:
                if hasattr(h, "poll") and h.poll() is None:
                    h.terminate()
            except Exception:
                pass
        if self.net is not None:
            try:
                self.net.stop()
            except Exception:
                pass
        self._clean_live_system()

    # ------------------------------------------------------------------
    # Public control actions
    # ------------------------------------------------------------------
    def set_strategy(self, strategy: str) -> Dict[str, Any]:
        if strategy not in VALID_STRATEGIES:
            raise ValueError("Unsupported strategy: %s" % strategy)
        with self.lock:
            self.strategy = strategy
            if strategy == "fixed_0.5":
                self.poll_interval_sec = 0.5
            elif strategy == "fixed_1":
                self.poll_interval_sec = 1.0
            elif strategy in ("fixed_2", "threshold", "adaptive"):
                self.poll_interval_sec = 2.0
            self.below_count = 0
            self._write_ryu_cmd({"action": "strategy", "strategy": strategy})
            self._log_event("info", "Switched monitoring strategy to '%s'" % strategy)
            return {"ok": True, "strategy": self.strategy}

    def send_traffic(
        self,
        src: str,
        dst: str,
        protocol: str = "udp",
        rate_mbps: float = 3.0,
        duration: int = 15,
    ) -> Dict[str, Any]:
        with self.lock:
            src_h = self._host_by_name_or_ip(src)
            dst_h = self._host_by_name_or_ip(dst)
            if src_h is None or dst_h is None:
                raise ValueError("Invalid source or destination host")
            if src_h["name"] == dst_h["name"]:
                raise ValueError("Source and destination must be different hosts")
            if not src_h["active"]:
                raise ValueError("Host %s (%s) is INACTIVE (flagged/blocked)" % (src_h["name"], src_h["ip"]))

            rate = max(0.1, min(20.0, float(rate_mbps)))
            dur = max(2, min(60, int(duration)))
            proto = protocol.lower()
            now = time.monotonic()

            if self.live and self.net is not None:
                snode = self.net.get(src_h["name"])
                if proto == "icmp":
                    p = snode.popen(["ping", "-i", "0.5", "-c", str(dur * 2), dst_h["ip"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                elif proto == "tcp":
                    p = snode.popen(["iperf3", "-c", dst_h["ip"], "-p", "5201", "-b", "%gM" % rate, "-t", str(dur)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                else:
                    p = snode.popen(["iperf3", "-c", dst_h["ip"], "-u", "-b", "%gM" % rate, "-t", str(dur), "-p", "5201", "-l", "1400"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                self._live_handles.append(p)

            flow = {
                "id": "flow_%d" % int(now * 1000),
                "src_name": src_h["name"],
                "src_ip": src_h["ip"],
                "dst_name": dst_h["name"],
                "dst_ip": dst_h["ip"],
                "protocol": proto.upper(),
                "rate_mbps": rate if proto != "icmp" else 0.05,
                "kind": "benign",
                "started_mono": now,
                "end_mono": now + dur,
                "flagged": False,
            }
            self.active_flows.append(flow)
            self._log_event(
                "info",
                "Started %s transfer: %s (%s) -> %s (%s) @ %.2f Mbps for %ds"
                % (proto.upper(), src_h["name"], src_h["ip"], dst_h["name"], dst_h["ip"], flow["rate_mbps"], dur),
            )
            return {"ok": True, "flow": flow}

    def start_pattern(self, pattern: str) -> Dict[str, Any]:
        with self.lock:
            now = time.monotonic()
            if pattern == "stop":
                self.active_pattern = None
                self.active_flows = []
                self._log_event("info", "Stopped active traffic pattern and cleared flows")
                return {"ok": True, "pattern": None}
            if pattern not in ("stable", "burst", "ramp"):
                raise ValueError("Unsupported pattern: %s" % pattern)

            self.active_pattern = pattern
            self.pattern_start_mono = now
            self.pattern_duration_sec = 30.0
            # Remove prior pattern-generated flows
            self.active_flows = [f for f in self.active_flows if f.get("kind") != "pattern"]

            if self.live and self.net is not None:
                h1 = self.net.get("h_sensor1")
                if pattern == "stable":
                    self._live_handles.append(h1.popen(["iperf3", "-c", "10.0.0.3", "-u", "-b", "3M", "-t", "29", "-p", "5201", "-l", "1400"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
                elif pattern == "burst":
                    self._live_handles.append(h1.popen(["iperf3", "-c", "10.0.0.3", "-u", "-b", "3M", "-t", "29", "-p", "5201", "-l", "1400"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
                    def _schedule_burst() -> None:
                        time.sleep(10.0)
                        with self.lock:
                            if self.active_pattern == "burst" and self.net is not None and not self.stop_event.is_set():
                                self._live_handles.append(self.net.get("h_sensor1").popen(["iperf3", "-c", "10.0.0.3", "-u", "-b", "7M", "-t", "8", "-p", "5203", "-l", "1400"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
                    threading.Thread(target=_schedule_burst, daemon=True).start()
                elif pattern == "ramp":
                    self._live_handles.append(h1.popen(["iperf3", "-c", "10.0.0.3", "-u", "-b", "2M", "-t", "29", "-p", "5201", "-l", "1400"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
                    def _schedule_ramp() -> None:
                        time.sleep(10.0)
                        with self.lock:
                            if self.active_pattern == "ramp" and self.net is not None and not self.stop_event.is_set():
                                self._live_handles.append(self.net.get("h_sensor1").popen(["iperf3", "-c", "10.0.0.3", "-u", "-b", "4M", "-t", "18", "-p", "5202", "-l", "1400"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
                        time.sleep(10.0)
                        with self.lock:
                            if self.active_pattern == "ramp" and self.net is not None and not self.stop_event.is_set():
                                self._live_handles.append(self.net.get("h_sensor1").popen(["iperf3", "-c", "10.0.0.3", "-u", "-b", "3M", "-t", "8", "-p", "5203", "-l", "1400"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
                    threading.Thread(target=_schedule_ramp, daemon=True).start()

            self._log_event("info", "Started Track-2 traffic pattern: '%s' (30s)" % pattern.upper())
            return {"ok": True, "pattern": pattern}

    def launch_attack(self, method: str, src: str = "h_att1", dst: str = "h_server") -> Dict[str, Any]:
        with self.lock:
            src_h = self._host_by_name_or_ip(src)
            dst_h = self._host_by_name_or_ip(dst)
            if src_h is None or dst_h is None:
                raise ValueError("Invalid attacker or target host")
            if src_h["protected"]:
                raise ValueError("Cannot launch attack from protected gateway %s" % src_h["ip"])
            if not src_h["active"]:
                raise ValueError("Host %s (%s) is already INACTIVE (flagged/blocked)" % (src_h["name"], src_h["ip"]))

            method_norm = method.lower()
            if method_norm == "tcp":
                method_norm = "syn"
            if method_norm not in ("syn", "udp", "icmp", "burst_attack", "ramp_attack"):
                raise ValueError("Unsupported attack method: %s" % method)

            now = time.monotonic()
            # Rate profile for simulation visibility and live capped attack
            peak_rate = 8.5 if method_norm in ("burst_attack", "udp") else (7.5 if method_norm == "ramp_attack" else 6.5)

            if self.live and self.net is not None:
                att_node = self.net.get(src_h["name"])
                if method_norm in ("syn", "burst_attack"):
                    cmd = ["hping3", "-S", "-p", "80", "-d", "800", "-i", "u1000", "-c", "15000", dst_h["ip"]]
                elif method_norm in ("udp", "ramp_attack"):
                    cmd = ["hping3", "--udp", "-p", "1883", "-d", "800", "-i", "u1000", "-c", "15000", dst_h["ip"]]
                else:
                    cmd = ["hping3", "--icmp", "-d", "800", "-i", "u1000", "-c", "15000", dst_h["ip"]]
                self._live_handles.append(att_node.popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))

            label_map = {"syn": "TCP_SYN", "udp": "UDP_FLOOD", "icmp": "ICMP_FLOOD", "burst_attack": "BURST_ATK", "ramp_attack": "RAMP_ATK"}
            flow = {
                "id": "atk_%d" % int(now * 1000),
                "src_name": src_h["name"],
                "src_ip": src_h["ip"],
                "dst_name": dst_h["name"],
                "dst_ip": dst_h["ip"],
                "protocol": label_map.get(method_norm, method_norm.upper()),
                "rate_mbps": peak_rate,
                "kind": "attack",
                "method": method_norm,
                "started_mono": now,
                "end_mono": now + 20.0,
                "detect_at_mono": now + max(0.6, self.poll_interval_sec),
                "flagged": False,
            }
            self.active_flows.append(flow)
            self._log_event(
                "warn",
                "Attack launched [%s]: %s (%s) -> %s (%s) [Active until flagged]"
                % (method_norm.upper(), src_h["name"], src_h["ip"], dst_h["name"], dst_h["ip"]),
            )
            return {"ok": True, "flow": flow}

    def flag_host(self, ip: str, reason: str = "Flagged by SDN Controller (DROP rule)") -> Dict[str, Any]:
        with self.lock:
            host = self._host_by_name_or_ip(ip)
            if host is None:
                raise ValueError("Host not found: %s" % ip)
            if host["protected"]:
                raise ValueError("Host %s (%s) is protected and cannot be blocked" % (host["name"], host["ip"]))
            host["active"] = False
            host["status"] = "INACTIVE"
            host["flagged"] = True
            host["flag_reason"] = reason
            host["flagged_at"] = _now_hms()
            host["tx_mbps"] = 0.0
            # Terminate/block active flows from this flagged host
            for f in self.active_flows:
                if f["src_ip"] == host["ip"]:
                    f["flagged"] = True
                    f["end_mono"] = time.monotonic()
            self._write_ryu_cmd({"action": "flag_ip", "ip": host["ip"], "reason": reason})
            self._log_event(
                "alert",
                "FLAGGED -> INACTIVE: %s (%s) blocked via OpenFlow DROP priority=65535 (%s)"
                % (host["name"], host["ip"], reason),
            )
            return {"ok": True, "host": host}

    def _stop_live_traffic(self) -> None:
        """Stop active client traffic/attack processes while keeping iperf3 servers running."""
        if not self.live:
            return
        for proc in ("hping3", "ping"):
            try:
                subprocess.run(["killall", "-9", proc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception:
                pass
        try:
            subprocess.run(["pkill", "-9", "-f", "iperf3 -c"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass
        kept: List[Any] = []
        for h in self._live_handles:
            try:
                args = getattr(h, "args", None) or []
                if isinstance(args, (list, tuple)) and "-s" in args:
                    kept.append(h)
                    continue
                if hasattr(h, "poll") and h.poll() is None:
                    h.terminate()
            except Exception:
                pass
        self._live_handles = kept

    def unblock_host(self, ip: Optional[str] = None, unblock_all: bool = False) -> Dict[str, Any]:
        with self.lock:
            if unblock_all:
                for h in self.hosts.values():
                    h["active"] = True
                    h["status"] = "ACTIVE"
                    h["flagged"] = False
                    h["flag_reason"] = ""
                    h["flagged_at"] = None
                self._stop_live_traffic()
                self._write_ryu_cmd({"action": "reset", "strategy": self.strategy})
                self._log_event("info", "Reset all hosts to ACTIVE and cleared OpenFlow DROP rules")
                return {"ok": True}
            if not ip:
                raise ValueError("Provide ip or all=true")
            host = self._host_by_name_or_ip(ip)
            if host is None:
                raise ValueError("Host not found: %s" % ip)
            host["active"] = True
            host["status"] = "ACTIVE"
            host["flagged"] = False
            host["flag_reason"] = ""
            host["flagged_at"] = None
            self._write_ryu_cmd({"action": "unblock_ip", "ip": host["ip"]})
            self._log_event("info", "Restored %s (%s) -> ACTIVE (DROP rule removed)" % (host["name"], host["ip"]))
            return {"ok": True, "host": host}

    def reset(self) -> Dict[str, Any]:
        with self.lock:
            self.active_pattern = None
            self.active_flows.clear()
            self.timeline.clear()
            self.events.clear()
            self.stats_requests = 0
            self.stats_replies = 0
            self.total_messages = 0
            self.ewma = None
            self.below_count = 0
            self.score = 0.0
            self.utilization = 0.0
            self.congested = False
            self.cpu_seconds = 0.0
            self.start_mono = time.monotonic()
            self.last_poll_mono = self.start_mono
            self._stop_live_traffic()
            self._init_hosts()
            self._write_ryu_cmd({"action": "reset", "strategy": self.strategy})
            self._log_event("info", "Session counters and topology reset (all hosts ACTIVE)")
            return {"ok": True}

    # ------------------------------------------------------------------
    # Simulation / Live tick loop
    # ------------------------------------------------------------------
    def _pattern_rate(self, now: float) -> float:
        if not self.active_pattern:
            return 0.0
        dt = now - self.pattern_start_mono
        if dt >= self.pattern_duration_sec:
            self.active_pattern = None
            self._log_event("info", "Traffic pattern completed")
            return 0.0
        if self.active_pattern == "stable":
            return 0.3 * self.capacity_mbps
        if self.active_pattern == "burst":
            # 30% base + 70% burst for t in [10, 18)s
            if 10.0 <= dt < 18.0:
                return 1.0 * self.capacity_mbps
            return 0.3 * self.capacity_mbps
        if self.active_pattern == "ramp":
            # 3-stage additive step: 20% -> 60% -> 90%
            if dt >= 20.0:
                return 0.9 * self.capacity_mbps
            if dt >= 10.0:
                return 0.6 * self.capacity_mbps
            return 0.2 * self.capacity_mbps
        return 0.0

    def _step_simulation(self, now: float) -> None:
        with self.lock:
            # Expire finished flows & auto-flag pending attacks once detected
            live_flows: List[Dict[str, Any]] = []
            for f in self.active_flows:
                if f.get("flagged") or now >= f["end_mono"]:
                    continue
                if f["kind"] == "attack" and now >= f.get("detect_at_mono", now + 99):
                    src_ip = f["src_ip"]
                    method = f.get("method", "ddos").upper()
                    # Auto-flag attacker: flips host ACTIVE -> INACTIVE
                    h = self._host_by_name_or_ip(src_ip)
                    if h is not None and h["active"] and not h["protected"]:
                        h["active"] = False
                        h["status"] = "INACTIVE"
                        h["flagged"] = True
                        h["flag_reason"] = "%s flagged by LightGBM (p=0.999) -> DROP priority=65535" % method
                        h["flagged_at"] = _now_hms()
                        h["tx_mbps"] = 0.0
                        self._log_event(
                            "alert",
                            "ML FLAGGED -> INACTIVE: %s (%s) [%s] blocked at line rate"
                            % (h["name"], h["ip"], method),
                        )
                    continue
                live_flows.append(f)
            self.active_flows = live_flows

            # Compute per-host and aggregate bottleneck utilization
            for h in self.hosts.values():
                h["tx_mbps"] = 0.0

            pat_mbps = self._pattern_rate(now)
            if pat_mbps > 0 and self.hosts["h_sensor1"]["active"]:
                self.hosts["h_sensor1"]["tx_mbps"] += round(pat_mbps, 2)

            total_mbps = pat_mbps
            for f in self.active_flows:
                rate = float(f["rate_mbps"])
                if f["kind"] == "attack" and f.get("method") == "ramp_attack":
                    age = now - f["started_mono"]
                    rate = rate * min(1.0, 0.35 + 0.35 * age)
                total_mbps += rate
                sh = self._host_by_name_or_ip(f["src_name"])
                if sh is not None and sh["active"]:
                    sh["tx_mbps"] = round(sh["tx_mbps"] + rate, 2)

            self.utilization = min(1.05, total_mbps / max(0.1, self.capacity_mbps))
            self.congested = is_congested(self.utilization, CONGESTION_THRESHOLD)
            self.avg_rtt_ms = round(21.4 + (3.8 if self.congested else (0.9 if self.utilization > 0.5 else 0.0)), 2)

            # Advance controller poll timer (6 switches = 6 requests + 6 replies per poll)
            dt_poll = now - self.last_poll_mono
            if dt_poll >= self.poll_interval_sec:
                self.stats_requests += 6
                self.stats_replies += 6
                self.total_messages = self.stats_requests + self.stats_replies
                self.cpu_seconds = round(self.cpu_seconds + 0.0042, 5)
                if self.strategy == "fixed_0.5":
                    self.poll_interval_sec = fixed_interval(0.5)
                    self.score = 0.0
                elif self.strategy == "fixed_1":
                    self.poll_interval_sec = fixed_interval(1.0)
                    self.score = 0.0
                elif self.strategy == "fixed_2":
                    self.poll_interval_sec = fixed_interval(2.0)
                    self.score = 0.0
                elif self.strategy == "threshold":
                    self.poll_interval_sec, self.below_count = threshold_interval(
                        self.utilization, self.poll_interval_sec, self.below_count
                    )
                    self.score = 1.0 if self.poll_interval_sec <= 0.5 else 0.0
                else:
                    self.poll_interval_sec, self.ewma, self.score = adaptive_interval(
                        self.utilization, self.ewma, max(0.001, dt_poll)
                    )
                self.last_poll_mono = now
                if self.congested:
                    self._log_event(
                        "warn",
                        "CONGESTION >=80%% on s2-eth2 (util=%.1f%%, next_poll=%.2fs)"
                        % (self.utilization * 100.0, self.poll_interval_sec),
                    )

            self.timeline.append({
                "elapsed_sec": round(now - self.start_mono, 2),
                "util_pct": round(self.utilization * 100.0, 2),
                "poll_interval_sec": round(self.poll_interval_sec, 3),
                "total_messages": self.total_messages,
            })

    def _step_live(self, now: float) -> None:
        # Read kernel 100ms bottleneck counter + Ryu live state snapshot
        kernel_util = self.utilization
        iface_path = "/sys/class/net/%s/statistics/tx_bytes" % BOTTLENECK_IFACE
        if os.path.isfile(iface_path):
            try:
                with open(iface_path, "r", encoding="utf-8") as fh:
                    val = int(fh.read().strip())
                if self._last_tx_bytes is not None and self._last_tx_mono is not None and now > self._last_tx_mono:
                    kernel_util = min(1.2, max(0.0, (val - self._last_tx_bytes) * 8.0 / (now - self._last_tx_mono) / (self.capacity_mbps * 1e6)))
                self._last_tx_bytes = val
                self._last_tx_mono = now
            except (OSError, ValueError):
                pass

        ryu_state: Optional[Dict[str, Any]] = None
        if os.path.isfile(STATE_PATH):
            try:
                with open(STATE_PATH, "r", encoding="utf-8") as fh:
                    ryu_state = json.load(fh)
            except (OSError, ValueError):
                pass

        with self.lock:
            self.active_flows = [f for f in self.active_flows if now < f["end_mono"] and not f.get("flagged")]
            if self.active_pattern and (now - self.pattern_start_mono) >= self.pattern_duration_sec:
                self.active_pattern = None
                self._log_event("info", "Traffic pattern completed")

            ack_ok = ryu_state is not None and int(ryu_state.get("ack_seq", -1)) >= self._cmd_seq
            if ryu_state and ack_ok:
                ryu_util = float(ryu_state.get("utilization", kernel_util))
                self.utilization = max(kernel_util, ryu_util) if kernel_util > 0.01 else ryu_util
                prev_cong = self.congested
                self.congested = is_congested(self.utilization, CONGESTION_THRESHOLD)
                if self.congested and not prev_cong:
                    self._log_event("warn", "CONGESTION >=80%% on s2-eth2 (util=%.1f%%)" % (self.utilization * 100.0))
                self.poll_interval_sec = float(ryu_state.get("poll_interval_sec", self.poll_interval_sec))
                self.score = float(ryu_state.get("score", self.score))
                self.stats_requests = int(ryu_state.get("stats_requests", self.stats_requests))
                self.stats_replies = int(ryu_state.get("stats_replies", self.stats_replies))
                self.total_messages = int(ryu_state.get("total_messages", self.stats_requests + self.stats_replies))
                self.cpu_seconds = float(ryu_state.get("cpu_seconds", self.cpu_seconds))
                blocked = ryu_state.get("blocked_ips", {}) or {}
                ryu_tx = ryu_state.get("host_tx_mbps", {}) or {}
                for h in self.hosts.values():
                    if h["ip"] in blocked:
                        if not h["flagged"]:
                            self._log_event(
                                "alert",
                                "ML FLAGGED -> INACTIVE: %s (%s) (%s)" % (h["name"], h["ip"], blocked[h["ip"]]),
                            )
                        h["active"] = False
                        h["status"] = "INACTIVE"
                        h["flagged"] = True
                        h["flag_reason"] = str(blocked[h["ip"]])
                        h["tx_mbps"] = 0.0
                        for f in self.active_flows:
                            if f["src_ip"] == h["ip"]:
                                f["flagged"] = True
                    else:
                        if h["flagged"]:
                            h["active"] = True
                            h["status"] = "ACTIVE"
                            h["flagged"] = False
                            h["flag_reason"] = ""
                            h["flagged_at"] = None
                        tx_val = float(ryu_tx.get(h["ip"], 0.0))
                        if tx_val <= 0.0:
                            for f in self.active_flows:
                                if f["src_ip"] == h["ip"] and not f.get("flagged"):
                                    tx_val = round(tx_val + float(f["rate_mbps"]), 2)
                        h["tx_mbps"] = tx_val
                self.active_flows = [f for f in self.active_flows if not f.get("flagged")]
            elif ryu_state is None:
                self.utilization = kernel_util
                self.congested = is_congested(self.utilization)
                for h in self.hosts.values():
                    h["tx_mbps"] = 0.0
                for f in self.active_flows:
                    sh = self._host_by_name_or_ip(f["src_name"])
                    if sh is not None and sh["active"]:
                        sh["tx_mbps"] = round(sh["tx_mbps"] + float(f["rate_mbps"]), 2)

            self.timeline.append({
                "elapsed_sec": round(now - self.start_mono, 2),
                "util_pct": round(self.utilization * 100.0, 2),
                "poll_interval_sec": round(self.poll_interval_sec, 3),
                "total_messages": self.total_messages,
            })

    def _run_loop(self) -> None:
        while not self.stop_event.is_set():
            now = time.monotonic()
            try:
                if self.live:
                    self._step_live(now)
                else:
                    self._step_simulation(now)
            except Exception as exc:
                logger.error("Dashboard loop error: %s", exc)
            self.stop_event.wait(0.25)

    def get_state_snapshot(self) -> Dict[str, Any]:
        with self.lock:
            # Sort hosts: ACTIVE first, then INACTIVE (flagged)
            host_list = sorted(
                list(self.hosts.values()),
                key=lambda h: (0 if h["active"] else 1, h["switch"], h["port"]),
            )
            active_count = sum(1 for h in host_list if h["active"])
            inactive_count = len(host_list) - active_count
            return {
                "mode": "live" if self.live else "simulation",
                "elapsed_sec": round(max(0.0, time.monotonic() - self.start_mono), 1),
                "strategy": self.strategy,
                "capacity_mbps": self.capacity_mbps,
                "poll_interval_sec": round(self.poll_interval_sec, 3),
                "utilization_pct": round(self.utilization * 100.0, 1),
                "congested": self.congested,
                "score": round(self.score, 3),
                "stats_requests": self.stats_requests,
                "stats_replies": self.stats_replies,
                "total_messages": self.total_messages,
                "avg_rtt_ms": self.avg_rtt_ms,
                "packet_loss_pct": self.packet_loss_pct,
                "cpu_seconds": self.cpu_seconds,
                "active_pattern": self.active_pattern,
                "active_host_count": active_count,
                "inactive_host_count": inactive_count,
                "hosts": host_list,
                "switches": [{"id": "s%d" % i, "dpid": "%016x" % i} for i in range(1, 7)],
                "primary_links": list(PRIMARY_SWITCH_LINKS),
                "alternate_links": list(ALTERNATE_SWITCH_LINKS),
                "active_flows": list(self.active_flows),
                "timeline": list(self.timeline),
                "events": list(self.events),
            }


def create_handler(engine: DashboardEngine):
    """Build HTTP handler bound to a DashboardEngine instance."""

    class DashboardHTTPHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            logger.debug("HTTP %s - %s", self.address_string(), format % args)

        def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_file(self, filename: str, content_type: str) -> None:
            fpath = os.path.join(STATIC_DIR, filename)
            if not os.path.isfile(fpath):
                self._send_json(404, {"error": "Not found"})
                return
            with open(fpath, "rb") as fh:
                data = fh.read()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _read_json_body(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                self._send_file("index.html", "text/html; charset=utf-8")
            elif path == "/style.css":
                self._send_file("style.css", "text/css; charset=utf-8")
            elif path == "/app.js":
                self._send_file("app.js", "application/javascript; charset=utf-8")
            elif path == "/api/state":
                self._send_json(200, engine.get_state_snapshot())
            else:
                self._send_json(404, {"error": "Unknown route"})

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            try:
                body = self._read_json_body()
                if path == "/api/strategy":
                    res = engine.set_strategy(str(body.get("strategy", "adaptive")))
                elif path == "/api/send":
                    res = engine.send_traffic(
                        src=str(body.get("src", "h_sensor1")),
                        dst=str(body.get("dst", "h3")),
                        protocol=str(body.get("protocol", "udp")),
                        rate_mbps=float(body.get("rate_mbps", 3.0)),
                        duration=int(body.get("duration", 15)),
                    )
                elif path == "/api/pattern":
                    res = engine.start_pattern(str(body.get("pattern", "burst")))
                elif path == "/api/attack":
                    res = engine.launch_attack(
                        method=str(body.get("method", "syn")),
                        src=str(body.get("src", "h_att1")),
                        dst=str(body.get("dst", "h_server")),
                    )
                elif path == "/api/flag":
                    res = engine.flag_host(
                        ip=str(body.get("ip", "")),
                        reason=str(body.get("reason", "Manually Flagged by Operator")),
                    )
                elif path == "/api/unblock":
                    res = engine.unblock_host(
                        ip=body.get("ip"),
                        unblock_all=bool(body.get("all", False)),
                    )
                elif path == "/api/reset":
                    res = engine.reset()
                else:
                    self._send_json(404, {"error": "Unknown API endpoint"})
                    return
                self._send_json(200, res)
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})

    return DashboardHTTPHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="Interactive 6-Switch IoT Adaptive SDN Monitoring UI")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (use 127.0.0.1 with SSH -L forwarding)")
    parser.add_argument("--port", type=int, default=8080, help="HTTP port (default: 8080)")
    parser.add_argument("--live", action="store_true", help="Run live Mininet + Ryu mode (requires sudo on Ubuntu)")
    parser.add_argument("--simulate", action="store_true", help="Run standalone simulator mode (default if --live not set)")
    parser.add_argument("--capacity-mbps", type=float, default=10.0, help="Bottleneck link capacity in Mbps")
    args = parser.parse_args()

    live_mode = bool(args.live) and not bool(args.simulate)
    if live_mode and os.geteuid() != 0:
        logger.error("--live mode requires sudo (Mininet). Run with sudo or omit --live for simulation mode.")
        return 1

    engine = DashboardEngine(live=live_mode, capacity_mbps=args.capacity_mbps)
    engine.start()
    server = ThreadingHTTPServer((args.host, args.port), create_handler(engine))
    logger.info("Dashboard UI ready at http://%s:%d (mode=%s)", args.host, args.port, "live" if live_mode else "simulation")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down dashboard...")
    finally:
        server.server_close()
        engine.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
