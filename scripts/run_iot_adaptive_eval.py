#!/usr/bin/env python3
"""
Automated IoT Edge Adaptive Monitoring + ML DDoS Mitigation Matrix Runner.
Evaluates fixed_5, fixed_1, threshold, and adaptive polling on IoTTopology (s1 + 10 hosts)
with live LightGBM detection and OpenFlow DROP mitigation.
Python 3.9 compatible.
"""

import argparse
import csv
import json
import logging
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import yaml

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from topology.topo_iot import IoTTopology

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [IoTAdaptiveEval] %(message)s",
)
logger = logging.getLogger("IoTAdaptiveEval")

IOT_ADM_CONFIG = "/tmp/iot_adm_config.json"
RUN_ID_FILE = "/tmp/sdn_run_id.txt"
VICTIM_IP = "10.0.0.100"

ATTACKER_FOR_TYPE: Dict[str, Tuple[str, str]] = {
    "syn": ("h_att1", "10.0.0.11"),
    "udp": ("h_att2", "10.0.0.12"),
    "icmp": ("h_att3", "10.0.0.13"),
}

DEFAULT_STRATEGIES = ["fixed_5", "fixed_1", "threshold", "adaptive"]
DEFAULT_ATTACKS = ["syn", "udp", "icmp", "benign"]


def load_results_root() -> str:
    cfg_path = os.path.join(ROOT, "configs", "config.yaml")
    rel_dir = "artifacts/iot_adaptive"
    if os.path.isfile(cfg_path):
        with open(cfg_path, "r", encoding="utf-8") as fh:
            cfg = yaml.safe_load(fh) or {}
        rel_dir = str((cfg.get("adaptive_monitoring") or {}).get("results_dir", rel_dir))
    return os.path.join(ROOT, rel_dir)


def clean_system() -> None:
    """Remove lingering traffic tools and switch s1 without killing Ryu."""
    for proc in ("iperf3", "ping", "hping3"):
        try:
            subprocess.run(["killall", "-9", proc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["pkill", "-9", "-f", proc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass
    try:
        subprocess.run(["ovs-vsctl", "--if-exists", "del-br", "s1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass
    try:
        res = subprocess.run(["ip", "-o", "link", "show"], stdout=subprocess.PIPE, text=True)
        for line in res.stdout.splitlines():
            parts = line.split(":")
            if len(parts) >= 2:
                intf = parts[1].strip().split("@")[0]
                if intf.startswith(("s1-", "h_")):
                    subprocess.run(["ip", "link", "delete", intf], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass


def terminate_handles(handles: List[Any]) -> None:
    for handle in handles:
        try:
            if hasattr(handle, "poll") and handle.poll() is None:
                handle.terminate()
            elif hasattr(handle, "close"):
                handle.close()
        except Exception:
            pass
    time.sleep(0.3)
    for handle in handles:
        try:
            if hasattr(handle, "poll") and handle.poll() is None:
                handle.kill()
        except Exception:
            pass


def parse_ping_log(content: str) -> Tuple[float, float]:
    loss_pct = 0.0
    avg_rtt = 0.0
    for line in content.splitlines():
        if "packet loss" in line:
            for part in line.split(","):
                if "packet loss" in part:
                    m = re.search(r"([\d.]+)%\s*packet loss", part)
                    if m:
                        loss_pct = float(m.group(1))
        if "min/avg/max" in line or "rtt " in line:
            parts = line.split("=")
            if len(parts) >= 2:
                rtt_vals = parts[1].strip().split("/")
                if len(rtt_vals) >= 2:
                    avg_rtt = float(rtt_vals[1])
    return loss_pct, avg_rtt


def parse_iperf_udp_log(content: str) -> Tuple[float, float]:
    """Extract receiver bitrate (kbps) and datagram loss (%) from iperf3 UDP output."""
    kbps = 0.0
    loss_pct = 0.0
    for line in content.splitlines():
        if "receiver" in line:
            m_rate = re.search(r"([\d.]+)\s+(K|M|G)?bits/sec", line)
            if m_rate:
                val = float(m_rate.group(1))
                unit = m_rate.group(2) or ""
                if unit == "M":
                    kbps = val * 1000.0
                elif unit == "G":
                    kbps = val * 1000000.0
                elif unit == "K":
                    kbps = val
                else:
                    kbps = val / 1000.0
            m_loss = re.search(r"\(([\d.]+)%\)", line)
            if m_loss:
                loss_pct = float(m_loss.group(1))
    return round(kbps, 2), round(loss_pct, 2)


def parse_ovs_drop_stats(flow_dump: str) -> Tuple[int, int, List[str]]:
    """Return (total_dropped_packets, total_dropped_bytes, blocked_ips) from OVS dump."""
    total_pkts = 0
    total_bytes = 0
    blocked_ips: List[str] = []
    for line in flow_dump.splitlines():
        if "actions=drop" not in line:
            continue
        m_ip = re.search(r"\bnw_src=([0-9.]+)", line)
        if m_ip:
            blocked_ips.append(m_ip.group(1))
        m_pkts = re.search(r"\bn_packets=(\d+)", line)
        m_bytes = re.search(r"\bn_bytes=(\d+)", line)
        if m_pkts:
            total_pkts += int(m_pkts.group(1))
        if m_bytes:
            total_bytes += int(m_bytes.group(1))
    return total_pkts, total_bytes, sorted(set(blocked_ips))


def _write_adm_config(payload: Dict[str, Any]) -> None:
    with open(IOT_ADM_CONFIG, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)


def _attack_cmd(attack_type: str, attack_duration: int) -> List[str]:
    rate = 1000
    count = max(1, rate * attack_duration)
    if attack_type == "syn":
        return ["hping3", "-S", "-p", "80", "-i", "u1000", "-c", str(count), VICTIM_IP]
    if attack_type == "udp":
        return ["hping3", "--udp", "-p", "1883", "-i", "u1000", "-c", str(count), VICTIM_IP]
    if attack_type == "icmp":
        return ["hping3", "--icmp", "-i", "u1000", "-c", str(count), VICTIM_IP]
    raise ValueError("Unsupported attack type: %s" % attack_type)


def run_cell(
    strategy: str,
    attack_type: str,
    duration: int,
    attack_start: int,
    attack_end: int,
    results_root: str,
    disable_mitigation: bool = False,
) -> Dict[str, Any]:
    from mininet.link import TCLink
    from mininet.net import Mininet
    from mininet.node import OVSSwitch, RemoteController

    run_id = "%s_%s" % (attack_type, strategy)
    out_dir = os.path.join(results_root, run_id)
    os.makedirs(out_dir, exist_ok=True)
    try:
        os.chmod(results_root, 0o777)
        os.chmod(out_dir, 0o777)
    except OSError:
        pass

    clean_system()
    for stale_name in ("controller_summary.json", "controller_samples.csv", "flow_predictions.csv"):
        stale_path = os.path.join(out_dir, stale_name)
        if os.path.isfile(stale_path):
            try:
                os.remove(stale_path)
            except OSError:
                pass
    with open(RUN_ID_FILE, "w", encoding="utf-8") as fh:
        fh.write("none\n")
    _write_adm_config({"run_id": None, "status": "warmup", "strategy": strategy})

    handles: List[Any] = []
    net = None
    try:
        net = Mininet(
            topo=IoTTopology(),
            controller=None,
            switch=OVSSwitch,
            link=TCLink,
            autoSetMacs=True,
            build=True,
        )
        net.addController("c0", controller=RemoteController, ip="127.0.0.1", port=6653)
        net.start()
        if not net.waitConnected(timeout=15):
            raise RuntimeError("Ryu controller not connected on port 6653")
        time.sleep(1.5)

        h_server = net.get("h_server")
        for port in ("5201", "5202", "5203", "5204"):
            handles.append(
                h_server.popen(
                    ["iperf3", "-s", "-p", port],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            )
        handles.append(
            h_server.popen(
                ["python3", "-m", "http.server", "80", "--bind", VICTIM_IP],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        )
        h_s1 = net.get("h_sensor1")
        handles.append(
            h_s1.popen(
                ["python3", "-m", "http.server", "8001", "--bind", "10.0.0.1"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        )
        time.sleep(0.8)

        # Warmup connectivity check
        if "0% packet loss" not in h_s1.cmd("ping -c 2 -W 1 %s" % VICTIM_IP):
            raise RuntimeError("Baseline sensor ping failed during warmup")
        h_server.cmd("ping -c 2 -W 1 10.0.0.1")

        # Start legitimate background IoT traffic across sensors/camera/user
        sensor_ping_path = os.path.join(out_dir, "sensor_ping.log")
        sensor_iperf_path = os.path.join(out_dir, "sensor_iperf.log")
        sensor_ping_fh = open(sensor_ping_path, "w", encoding="utf-8")
        sensor_iperf_fh = open(sensor_iperf_path, "w", encoding="utf-8")
        handles.extend([sensor_ping_fh, sensor_iperf_fh])

        handles.append(
            h_s1.popen(
                ["ping", "-n", "-i", "1", "-c", str(duration), VICTIM_IP],
                stdout=sensor_ping_fh,
                stderr=sensor_ping_fh,
            )
        )
        handles.append(
            h_s1.popen(
                ["iperf3", "-c", VICTIM_IP, "-p", "5201", "-b", "96K", "-t", str(max(1, duration - 2))],
                stdout=sensor_iperf_fh,
                stderr=sensor_iperf_fh,
            )
        )

        # Background steady bidirectional TCP (Pairflow=1, like MQTT/HTTP IoT telemetry)
        for port, (name, rate) in zip(
            ("5202", "5203", "5204"),
            (("h_sensor2", "96K"), ("h_sensor3", "96K"), ("h_camera1", "1M")),
        ):
            host = net.get(name)
            handles.append(
                host.popen(
                    ["ping", "-n", "-i", "1", "-w", str(duration), VICTIM_IP],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            )
            handles.append(
                host.popen(
                    ["iperf3", "-c", VICTIM_IP, "-p", port, "-b", rate, "-t", str(max(1, duration - 2))],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            )

        attacker_host_name: Optional[str] = None
        attacker_ip: Optional[str] = None
        if attack_type != "benign":
            attacker_host_name, attacker_ip = ATTACKER_FOR_TYPE[attack_type]

        # Synchronize run clock with Ryu controller
        base_start = time.monotonic()
        start_wall = datetime.now(timezone.utc).isoformat()
        _write_adm_config({
            "run_id": run_id,
            "strategy": strategy,
            "attack_type": attack_type,
            "attacker_ip": attacker_ip,
            "attack_start_sec": float(attack_start),
            "attack_end_sec": float(attack_end),
            "results_root": results_root,
            "log_flow_predictions": True,
            "disable_mitigation": disable_mitigation,
            "status": "running",
            "start_mono": base_start,
            "start_wall": start_wall,
        })

        attack_onset_sec: Optional[float] = None
        if attacker_host_name is not None:
            while time.monotonic() - base_start < attack_start:
                time.sleep(0.1)
            attack_onset_sec = round(time.monotonic() - base_start, 3)
            att_node = net.get(attacker_host_name)
            att_cmd = _attack_cmd(attack_type, max(1, attack_end - attack_start))
            handles.append(att_node.popen(att_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            logger.info("[%s] Attack %s launched at t=%.2fs", run_id, attack_type, attack_onset_sec)

        # Wait until near end of run while drop rules are still active
        while time.monotonic() - base_start < duration - 2.5:
            time.sleep(0.2)

        # Measure live mitigation effect on attacker and OVS switch
        s1 = net.get("s1")
        flow_dump = s1.cmd("ovs-ofctl dump-flows s1 -O OpenFlow13") if s1 else ""
        dropped_pkts, dropped_bytes, ovs_blocked_ips = parse_ovs_drop_stats(flow_dump)

        attack_ping_loss_pct: Optional[float] = None
        if attacker_host_name is not None:
            att_ping_out = net.get(attacker_host_name).cmd("ping -c 3 -W 1 %s" % VICTIM_IP)
            attack_ping_loss_pct, _ = parse_ping_log(att_ping_out)

        while time.monotonic() - base_start < duration:
            time.sleep(0.1)

        _write_adm_config({"run_id": None, "status": "idle"})
        time.sleep(0.6)

        sensor_ping_fh.flush()
        sensor_iperf_fh.flush()
        with open(sensor_ping_path, "r", encoding="utf-8") as fh:
            sensor_loss_pct, sensor_avg_rtt_ms = parse_ping_log(fh.read())
        with open(sensor_iperf_path, "r", encoding="utf-8") as fh:
            sensor_kbps, sensor_iperf_loss_pct = parse_iperf_udp_log(fh.read())

        ctrl_summary_path = os.path.join(out_dir, "controller_summary.json")
        ctrl_summary: Dict[str, Any] = {}
        if os.path.isfile(ctrl_summary_path):
            with open(ctrl_summary_path, "r", encoding="utf-8") as fh:
                ctrl_summary = json.load(fh)
        else:
            logger.error(
                "[%s] Missing controller_summary.json! Ensure ryu-manager controller/ddos_detector.py owns port 6653.",
                run_id,
            )

        events = ctrl_summary.get("mitigation_events", [])
        tp_events = [e for e in events if attacker_ip and e.get("src_ip") == attacker_ip]
        fp_events = [e for e in events if not attacker_ip or e.get("src_ip") != attacker_ip]

        first_detect_sec: Optional[float] = None
        detection_latency_sec: Optional[float] = None
        mitigation_rule_install_ms: Optional[float] = None
        if tp_events:
            first_detect_sec = float(tp_events[0]["elapsed_sec"])
            mitigation_rule_install_ms = float(tp_events[0]["mitigation_latency_ms"])
            if attack_onset_sec is not None:
                detection_latency_sec = max(0.0, round(first_detect_sec - attack_onset_sec, 3))

        manifest = {
            "run_id": run_id,
            "strategy": strategy,
            "attack_type": attack_type,
            "attacker_ip": attacker_ip,
            "duration_sec": duration,
            "attack_onset_sec": attack_onset_sec,
            "first_detect_sec": first_detect_sec,
            "detection_latency_sec": detection_latency_sec,
            "mitigation_rule_install_ms": mitigation_rule_install_ms,
            "stats_requests": ctrl_summary.get("stats_requests", 0),
            "stats_replies": ctrl_summary.get("stats_replies", 0),
            "total_messages": ctrl_summary.get("total_messages", 0),
            "poll_count": ctrl_summary.get("poll_count", 0),
            "avg_poll_interval_sec": ctrl_summary.get("avg_poll_interval_sec", 0.0),
            "cpu_seconds": ctrl_summary.get("cpu_seconds", 0.0),
            "true_positives": len(tp_events),
            "false_positives": len(fp_events),
            "false_positive_ips": [e.get("src_ip") for e in fp_events],
            "disable_mitigation": disable_mitigation,
            "predictions_logged": ctrl_summary.get("predictions_logged", 0),
            "skipped_counts": ctrl_summary.get("skipped_counts", {}),
            "attacker_blocked": bool(attacker_ip and attacker_ip in ovs_blocked_ips),
            "ovs_blocked_ips": ovs_blocked_ips,
            "ovs_dropped_packets": dropped_pkts,
            "ovs_dropped_bytes": dropped_bytes,
            "attack_ping_loss_pct": attack_ping_loss_pct,
            "sensor_ping_loss_pct": sensor_loss_pct,
            "sensor_ping_avg_rtt_ms": sensor_avg_rtt_ms,
            "sensor_iperf_kbps": sensor_kbps,
            "sensor_iperf_loss_pct": sensor_iperf_loss_pct,
        }
        with open(os.path.join(out_dir, "manifest.json"), "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=2)
        logger.info(
            "DONE %s | msgs=%s | detect_lat=%ss | drop_ms=%s | att_loss=%s%% | sensor_loss=%.1f%% | FP=%d",
            run_id,
            manifest["total_messages"],
            manifest["detection_latency_sec"],
            manifest["mitigation_rule_install_ms"],
            manifest["attack_ping_loss_pct"],
            manifest["sensor_ping_loss_pct"],
            manifest["false_positives"],
        )
        return manifest
    finally:
        try:
            _write_adm_config({"run_id": None, "status": "idle"})
        except Exception:
            pass
        terminate_handles(handles)
        if net is not None:
            try:
                net.stop()
            except Exception:
                pass
        clean_system()


def write_summary_markdown(manifests: List[Dict[str, Any]], results_root: str) -> str:
    summary_path = os.path.join(results_root, "iot_adaptive_summary.md")
    lines = [
        "# IoT Topology Adaptive Monitoring & ML DDoS Mitigation Evaluation",
        "",
        "| Run ID | Strategy | Attack | Total Msgs | Avg Poll (s) | Detect Latency (s) | DROP Install (ms) | Blocked | Attacker Loss | OVS Dropped Pkts | Sensor RTT (ms) | Sensor Loss | Sensor UDP (kbps) | False Positives | CPU (s) |",
        "| :--- | :--- | :--- | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for m in manifests:
        lat = "%.3f" % m["detection_latency_sec"] if m["detection_latency_sec"] is not None else "N/A"
        inst = "%.3f" % m["mitigation_rule_install_ms"] if m["mitigation_rule_install_ms"] is not None else "N/A"
        att_loss = "%.1f%%" % m["attack_ping_loss_pct"] if m["attack_ping_loss_pct"] is not None else "N/A"
        if m.get("disable_mitigation"):
            blk = "DISABLED"
        else:
            blk = "YES" if m["attacker_blocked"] else ("N/A" if m["attack_type"] == "benign" else "NO")
        lines.append(
            f"| `{m['run_id']}` | `{m['strategy']}` | `{m['attack_type']}` | {m['total_messages']} | {m['avg_poll_interval_sec']:.2f} | {lat} | {inst} | {blk} | {att_loss} | {m['ovs_dropped_packets']:,} | {m['sensor_ping_avg_rtt_ms']:.2f} | {m['sensor_ping_loss_pct']:.1f}% | {m['sensor_iperf_kbps']:.1f} | {m['false_positives']} | {m['cpu_seconds']:.4f} |"
        )
    lines.append("")
    with open(summary_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return summary_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Run adaptive monitoring + ML mitigation on IoTTopology")
    parser.add_argument("--strategies", default=",".join(DEFAULT_STRATEGIES))
    parser.add_argument("--attacks", default=",".join(DEFAULT_ATTACKS), help="Comma-separated: syn,udp,icmp,benign")
    parser.add_argument("--duration", type=int, default=40)
    parser.add_argument("--attack-start", type=int, default=15)
    parser.add_argument("--attack-end", type=int, default=35)
    parser.add_argument(
        "--results-dir",
        default="artifacts/iot_adaptive_v2",
        help="Separate results directory (default keeps artifacts/iot_adaptive untouched)",
    )
    parser.add_argument(
        "--disable-mitigation",
        action="store_true",
        help="Detection-only mode: evaluate LightGBM on all eligible flows without installing DROP rules",
    )
    args = parser.parse_args()

    if os.geteuid() != 0:
        logger.error("Must run with sudo (Mininet requirement): sudo python3 scripts/run_iot_adaptive_eval.py")
        return 1

    strategies = [s.strip() for s in args.strategies.split(",") if s.strip()]
    attacks = [a.strip() for a in args.attacks.split(",") if a.strip()]
    target_dir = args.results_dir
    if args.disable_mitigation and target_dir == "artifacts/iot_adaptive_v2":
        target_dir = "artifacts/iot_adaptive_detection_only"
    results_root = target_dir if os.path.isabs(target_dir) else os.path.abspath(os.path.join(ROOT, target_dir))
    os.makedirs(results_root, exist_ok=True)

    manifests: List[Dict[str, Any]] = []
    for attack in attacks:
        for strat in strategies:
            time.sleep(1.5)
            m = run_cell(
                strategy=strat,
                attack_type=attack,
                duration=args.duration,
                attack_start=args.attack_start,
                attack_end=args.attack_end,
                results_root=results_root,
                disable_mitigation=args.disable_mitigation,
            )
            manifests.append(m)

    summary_path = write_summary_markdown(manifests, results_root)
    logger.info("Summary written to %s", summary_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
