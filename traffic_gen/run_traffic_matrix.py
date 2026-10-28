#!/usr/bin/env python3
"""Run the fixed Phase 1.5 matrix on the local Mininet test topology."""
import argparse
import json
import logging
import os
import sys
import subprocess
import time
from typing import Any, Dict, List, Optional

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
LOG = logging.getLogger("traffic_matrix")
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
POLL_SEC = 5
OUTPUT = "data/real_mininet"
RUN_ID_FILE = "/tmp/sdn_run_id.txt"
VICTIM_IP = "10.0.0.100"
BENIGN_IPS = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"]
ATTACKER_IPS = ["10.0.0.11", "10.0.0.12", "10.0.0.13"]
SCENARIOS: List[Dict[str, Any]] = [
    {"run_id": "run_01_sanity", "name": "Collector Sanity Check", "duration": 60, "attack_type": "none", "attack_start": 0, "attack_end": 0, "target_port": 80},
    {"run_id": "run_02_benign_steady", "name": "Steady IoT Telemetry", "duration": 120, "attack_type": "none", "attack_start": 0, "attack_end": 0, "target_port": 1883},
    {"run_id": "run_03_benign_bursty", "name": "Bursty Smart Home", "duration": 120, "attack_type": "none", "attack_start": 0, "attack_end": 0, "target_port": 80},
    {"run_id": "run_04_syn_flood_high", "name": "Volumetric TCP SYN Flood", "duration": 120, "attack_type": "syn", "rate": 1000, "attack_start": 30, "attack_end": 90, "target_port": 80},
    {"run_id": "run_05_syn_flood_mod", "name": "Moderate TCP SYN Flood", "duration": 120, "attack_type": "syn", "rate": 500, "attack_start": 30, "attack_end": 90, "target_port": 80},
    {"run_id": "run_06_udp_flood_high", "name": "Volumetric UDP Flood", "duration": 120, "attack_type": "udp", "rate": 1000, "attack_start": 30, "attack_end": 90, "target_port": 1883},
    {"run_id": "run_07_udp_flood_mod", "name": "Moderate UDP Flood", "duration": 120, "attack_type": "udp", "rate": 500, "attack_start": 30, "attack_end": 90, "target_port": 1883},
    {"run_id": "run_08_icmp_flood", "name": "ICMP Echo Flood", "duration": 120, "attack_type": "icmp", "rate": 1000, "attack_start": 30, "attack_end": 90, "target_port": 0},
    {"run_id": "run_09_icmp_smurf", "name": "Spoofed ICMP Flood", "duration": 120, "attack_type": "icmp_spoof", "rate": 200, "attack_start": 30, "attack_end": 90, "target_port": 0},
    {"run_id": "run_10_lowrate_pulsing", "name": "Low-Rate Pulsing Flood", "duration": 180, "attack_type": "lowrate", "rate": 100, "attack_start": 30, "attack_end": 150, "target_port": 80},
    {"run_id": "run_11_lowrate_slowloris", "name": "Slow HTTP Starvation", "duration": 180, "attack_type": "slowloris", "rate": 20, "attack_start": 30, "attack_end": 150, "target_port": 80},
    {"run_id": "run_12_mixed_multi", "name": "Multi-Vector Mixed Attack", "duration": 180, "attack_type": "mixed", "rate": 300, "attack_start": 30, "attack_end": 150, "target_port": 80},
]

def _validate_scenarios() -> None:
    expected = ["run_%02d_%s" % (n, suffix) for n, suffix in enumerate(["sanity", "benign_steady", "benign_bursty", "syn_flood_high", "syn_flood_mod", "udp_flood_high", "udp_flood_mod", "icmp_flood", "icmp_smurf", "lowrate_pulsing", "lowrate_slowloris", "mixed_multi"], 1)]
    if [s["run_id"] for s in SCENARIOS] != expected:
        raise ValueError("Scenario IDs/order do not match docs/TRAFFIC_PLAN.md")
    for s in SCENARIOS:
        if s["duration"] <= 0 or (s["attack_type"] != "none" and not 1 <= s["rate"] <= (200 if s["run_id"] == "run_09_icmp_smurf" else 1000)):
            raise ValueError("Invalid duration or unsafe packet rate in %s" % s["run_id"])
        if s["attack_type"] != "none" and not 2 * POLL_SEC <= s["attack_start"] < s["attack_end"] <= s["duration"] - 2 * POLL_SEC:
            raise ValueError("Attack window must leave two poll intervals at each edge: %s" % s["run_id"])

def _write_run_id(value: str) -> None:
    with open(RUN_ID_FILE, "w", encoding="utf-8") as handle:
        handle.write(value)

def _record_process(processes: List[Any], process: Any) -> Any:
    """Record a process started in a Mininet host for exact-handle cleanup."""
    processes.append(process)
    return process


def terminate_processes(processes: List[Any]) -> None:
    """Terminate only the Popen handles recorded for this scenario."""
    for process in list(processes):
        try:
            if process.poll() is not None:
                continue
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
        except Exception:
            LOG.exception("Failed cleaning tracked helper process %r", process)


def _popen(host: Any, processes: List[Any], argv: List[str]) -> Any:
    """Start and track one foreground helper in a Mininet host namespace."""
    return _record_process(
        processes,
        host.popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL),
    )


def _start_servers(net: Any, processes: List[Any]) -> None:
    server = net.get("h_server")
    _popen(server, processes, ["iperf3", "-s"])
    _popen(server, processes, ["python3", "-m", "http.server", "80", "--bind", VICTIM_IP])
    sensor = net.get("h_sensor1")
    _popen(sensor, processes, ["python3", "-m", "http.server", "8001", "--bind", "10.0.0.1"])


def _start_benign(net: Any, duration: int, bursty: bool, processes: List[Any]) -> None:
    for name in ("h_sensor1", "h_sensor2", "h_sensor3", "h_sensor4", "h_camera1", "h_user1"):
        host = net.get(name)
        _popen(host, processes, ["ping", "-n", "-i", "1", "-w", str(duration), VICTIM_IP])
        _popen(host, processes, ["iperf3", "-c", VICTIM_IP, "-t", str(duration), "-i", "10"])
        rate = "96K" if name.startswith("h_sensor") or name == "h_camera1" else "320K"
        _popen(host, processes, ["iperf3", "-c", VICTIM_IP, "-u", "-b", rate, "-t", str(duration)])
        interval = "0.2" if bursty and name == "h_user1" else "1"
        probe_code = "\n".join([
            "import sys, time, urllib.request",
            "end = time.time() + int(sys.argv[1])",
            "interval = float(sys.argv[2])",
            "url = 'http://10.0.0.100/'",
            "while time.time() < end:",
            "    try:",
            "        urllib.request.urlopen(url, timeout=1).read(64)",
            "    except Exception:",
            "        pass",
            "    time.sleep(interval)",
        ])
        _popen(host, processes, ["python3", "-c", probe_code, str(duration), interval])

    # Exercise reverse-direction learning with ordinary, synchronous probes.
    time.sleep(2 * POLL_SEC)
    reverse_ping = net.get("h_server").cmd("ping -c 3 -W 1 10.0.0.1")
    LOG.info("Delayed reverse ping: %s", reverse_ping.strip())
    probe_program = "import urllib.request; print(urllib.request.urlopen('http://10.0.0.1:8001/',timeout=3).status)"
    probe_result = net.get("h_server").cmd("python3 -c %r" % probe_program)
    LOG.info("Reverse HTTP response: %s", probe_result.strip())


def _attack_commands(scenario: Dict[str, Any]) -> List[List[str]]:
    """Build bounded hping3 argv vectors without shell background jobs."""
    kind = scenario["attack_type"]
    port = int(scenario["target_port"])
    rate = int(scenario.get("rate", 1))
    attack_duration = int(scenario["attack_end"] - scenario["attack_start"])
    count = max(1, rate * attack_duration)
    interval = max(1000, int(1000000 / rate))
    if kind == "syn":
        return [["hping3", "-S", "-p", str(port), "-i", "u%d" % interval, "-c", str(count), VICTIM_IP]]
    if kind == "udp":
        return [["hping3", "--udp", "-p", str(port), "-i", "u%d" % interval, "-c", str(count), VICTIM_IP]]
    if kind == "icmp":
        return [["hping3", "--icmp", "-i", "u%d" % interval, "-c", str(count), VICTIM_IP]]
    if kind == "icmp_spoof":
        return [["hping3", "--icmp", "--spoof", "10.0.0.12", "-i", "u5000", "-c", str(count), VICTIM_IP]]
    if kind == "lowrate":
        return [["hping3", "-S", "-p", str(port), "-i", "u%d" % interval, "-c", str(count), VICTIM_IP]]
    if kind == "slowloris":
        return [["hping3", "-S", "-p", "80", "-i", "u50000", "-c", str(20 * attack_duration), VICTIM_IP]]
    if kind == "mixed":
        return [
            ["hping3", "-S", "-p", "80", "-i", "u3000", "-c", str(count), VICTIM_IP],
            ["hping3", "--udp", "-p", "1883", "-i", "u3000", "-c", str(count), VICTIM_IP],
            ["hping3", "--icmp", "-i", "u1000", "-c", str(count), VICTIM_IP],
        ]
    raise ValueError("Unsupported attack type: %s" % kind)


def execute_scenario(scenario: Dict[str, Any], net: Any, processes: List[Any], duration_override: Optional[int] = None) -> None:
    run_id = scenario["run_id"]
    duration = duration_override or scenario["duration"]
    attack_type = scenario["attack_type"] if duration_override is None else "none"
    run_start_ts = time.time()
    attack_start_ts = None
    attack_stop_ts = None
    manifest_written = False
    os.makedirs(OUTPUT, exist_ok=True)
    LOG.info("Starting %s (%s), duration=%ss", run_id, scenario["name"], duration)

    _start_servers(net, processes)
    time.sleep(1)
    _start_benign(net, duration, scenario.get("run_id") == "run_03_benign_bursty", processes)
    _write_run_id(run_id)
    time.sleep(2 * POLL_SEC)
    if attack_type != "none":
        before = max(0, int(scenario["attack_start"] - 2 * POLL_SEC))
        time.sleep(before)
        attacker = net.get("h_att1")
        attack_start_ts = time.time()
        for argv in _attack_commands(scenario):
            _popen(attacker, processes, argv)
        time.sleep(max(0, scenario["attack_end"] - scenario["attack_start"]))
        attack_stop_ts = time.time()
        after = max(2 * POLL_SEC, duration - 2 * POLL_SEC - before - (scenario["attack_end"] - scenario["attack_start"]))
        time.sleep(after)
    else:
        time.sleep(max(0, duration - 4 * POLL_SEC))

    manifest = {
        "run_id": run_id,
        "attack_type": attack_type,
        "attacker_ips": ["10.0.0.11", "10.0.0.12"] if scenario.get("attack_type") == "icmp_spoof" else (["10.0.0.11"] if attack_type != "none" else []),
        "victim_ip": VICTIM_IP,
        "benign_ips": BENIGN_IPS,
        "attack_start_ts": attack_start_ts,
        "attack_stop_ts": attack_stop_ts,
        "poll_sec": POLL_SEC,
        "duration": duration,
        "run_start_ts": run_start_ts,
        "run_stop_ts": time.time(),
    }
    path = os.path.join(OUTPUT, "manifest_%s.json" % run_id)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2)
        handle.write("\n")
    manifest_written = True
    LOG.info("Finished %s; manifest=%s", run_id, path)


def _run_with_mininet(scenario: Dict[str, Any], duration_override: Optional[int] = None) -> None:
    processes: List[Any] = []
    net = None
    try:
        from mininet.net import Mininet
        from mininet.node import RemoteController, OVSSwitch
        from mininet.link import TCLink
        from topology.topo_iot import IoTTopology
    except Exception as exc:
        raise RuntimeError("Mininet import failed: %s: %s" % (type(exc).__name__, exc))

    try:
        net = Mininet(topo=IoTTopology(), controller=None, switch=OVSSwitch, link=TCLink, autoSetMacs=True, build=True)
        net.addController("c0", controller=RemoteController, ip="127.0.0.1", port=6653)
        net.start()
        if not net.waitConnected(timeout=15):
            raise RuntimeError("Controller not connected: is ryu-manager running?")
        execute_scenario(scenario, net, processes, duration_override)
    finally:
        try:
            _write_run_id("none")
        except Exception:
            LOG.exception("Could not reset run-id file")
        try:
            terminate_processes(processes)
        except Exception:
            LOG.exception("Tracked helper cleanup failed")
        if net is not None:
            try:
                net.stop()
            except Exception:
                LOG.exception("Mininet stop failed")


def _print_scenarios(scenarios: List[Dict[str, Any]]) -> None:
    for item in scenarios:
        rate = item.get("rate", 0)
        LOG.info("%s | %s | %ss | attack=%s | max_pps=%s", item["run_id"], item["name"], item["duration"], item["attack_type"], rate)

def main() -> int:
    parser = argparse.ArgumentParser(description="Bounded Phase 1.5 Mininet traffic matrix")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--list", action="store_true")
    group.add_argument("--only", metavar="RUN_ID")
    group.add_argument("--sanity", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    _validate_scenarios()
    if args.sanity:
        selected = [{"run_id": "sanity_benign", "name": "60-second benign sanity", "duration": 60, "attack_type": "none", "target_port": 80}]
        override = 60
    elif args.only:
        selected = [s for s in SCENARIOS if s["run_id"] == args.only]
        if not selected:
            parser.error("unknown run_id: %s" % args.only)
        override = None
    elif args.list or args.dry_run:
        selected = SCENARIOS
        override = None
    else:
        parser.error("choose --list, --only RUN_ID, --sanity, or --dry-run")
    _print_scenarios(selected)
    if args.list or args.dry_run:
        print("DRY RUN: Mininet was not imported." if args.dry_run else "Scenario list only.")
        return 0
    for scenario in selected:
        _run_with_mininet(scenario, override)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
