#!/usr/bin/env python3
"""
Orchestrator for the 12-Run Experimental Traffic Matrix (Phase 1.5).
Executes the scenarios defined in docs/TRAFFIC_PLAN.md:
  1. run_01_sanity (60s benign baseline check)
  2. run_02_benign_steady (120s steady MQTT + RTSP)
  3. run_03_benign_bursty (120s bursty smart-home browsing)
  4. run_04_syn_flood_high (120s high rate SYN flood)
  5. run_05_syn_flood_mod (120s moderate SYN flood)
  6. run_06_udp_flood_high (120s volumetric UDP flood)
  7. run_07_udp_flood_mod (120s moderate UDP flood)
  8. run_08_icmp_flood (120s ICMP ping flood)
  9. run_09_icmp_smurf (120s spoofed ICMP flood)
  10. run_10_lowrate_pulsing (180s low-rate pulsing attack)
  11. run_11_lowrate_slowloris (180s slow-and-low connection hold)
  12. run_12_mixed_multi (180s multi-vector combined attack)
"""

import argparse
import logging
import os
import sys
import time
from typing import Any, Dict, List

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [TrafficOrchestrator] %(message)s"
)
logger = logging.getLogger("TrafficOrchestrator")

SCENARIOS: List[Dict[str, Any]] = [
    {
        "run_id": "run_01_sanity",
        "name": "Collector Sanity Check",
        "duration": 60,
        "attack_type": "none",
        "attack_start": 0,
        "attack_end": 0,
        "target_port": 80
    },
    {
        "run_id": "run_02_benign_steady",
        "name": "Steady IoT Telemetry",
        "duration": 120,
        "attack_type": "none",
        "attack_start": 0,
        "attack_end": 0,
        "target_port": 1883
    },
    {
        "run_id": "run_03_benign_bursty",
        "name": "Bursty Smart Home",
        "duration": 120,
        "attack_type": "none",
        "attack_start": 0,
        "attack_end": 0,
        "target_port": 80
    },
    {
        "run_id": "run_04_syn_flood_high",
        "name": "Volumetric TCP SYN Flood",
        "duration": 120,
        "attack_type": "syn",
        "rate": 10000,
        "attack_start": 30,
        "attack_end": 90,
        "target_port": 80
    },
    {
        "run_id": "run_05_syn_flood_mod",
        "name": "Moderate TCP SYN Flood",
        "duration": 120,
        "attack_type": "syn",
        "rate": 2000,
        "attack_start": 30,
        "attack_end": 90,
        "target_port": 80
    },
    {
        "run_id": "run_06_udp_flood_high",
        "name": "Volumetric UDP Flood",
        "duration": 120,
        "attack_type": "udp",
        "rate": 80,
        "attack_start": 30,
        "attack_end": 90,
        "target_port": 1883
    },
    {
        "run_id": "run_07_udp_flood_mod",
        "name": "Moderate UDP Flood",
        "duration": 120,
        "attack_type": "udp",
        "rate": 20,
        "attack_start": 30,
        "attack_end": 90,
        "target_port": 1883
    },
    {
        "run_id": "run_08_icmp_flood",
        "name": "ICMP Echo Flood",
        "duration": 120,
        "attack_type": "icmp",
        "attack_start": 30,
        "attack_end": 90,
        "target_port": 0
    },
    {
        "run_id": "run_09_icmp_smurf",
        "name": "Spoofed ICMP Flood",
        "duration": 120,
        "attack_type": "icmp",
        "attack_start": 30,
        "attack_end": 90,
        "target_port": 0
    },
    {
        "run_id": "run_10_lowrate_pulsing",
        "name": "Low-Rate Pulsing Flood",
        "duration": 180,
        "attack_type": "lowrate",
        "attack_start": 30,
        "attack_end": 150,
        "target_port": 80
    },
    {
        "run_id": "run_11_lowrate_slowloris",
        "name": "Slow HTTP Starvation",
        "duration": 180,
        "attack_type": "lowrate",
        "attack_start": 30,
        "attack_end": 150,
        "target_port": 80
    },
    {
        "run_id": "run_12_mixed_multi",
        "name": "Multi-Vector Mixed Attack",
        "duration": 180,
        "attack_type": "mixed",
        "attack_start": 30,
        "attack_end": 150,
        "target_port": 80
    }
]


def execute_scenario_mininet(scenario: Dict[str, Any], net: Any) -> None:
    """Execute scenario on live Mininet topology."""
    run_id = scenario["run_id"]
    duration = scenario["duration"]
    logger.info(">>> Executing scenario: %s (%s, duration=%ds) <<<", run_id, scenario["name"], duration)

    h_server = net.get("h_server")
    h_sensor1 = net.get("h_sensor1")
    h_camera1 = net.get("h_camera1")
    h_user1 = net.get("h_user1")
    h_att1 = net.get("h_att1")

    # Synchronize run_id with the Ryu stats collector
    try:
        with open("/tmp/sdn_run_id.txt", "w", encoding="utf-8") as f:
            f.write(run_id)
        logger.info("Set collector run_id to: %s", run_id)
    except OSError as err:
        logger.warning("Could not write /tmp/sdn_run_id.txt: %s", err)

    # Start benign sensors and camera in background
    h_sensor1.cmd(f"python3 -m traffic_gen.benign_traffic --role sensor --duration {duration} &")
    h_camera1.cmd(f"python3 -m traffic_gen.benign_traffic --role camera --duration {duration} &")
    h_user1.cmd(f"python3 -m traffic_gen.benign_traffic --role user --duration {duration} &")

    # Handle attack timing
    attack_type = scenario["attack_type"]
    if attack_type != "none":
        attack_start = scenario.get("attack_start", 30)
        attack_duration = scenario.get("attack_end", 90) - attack_start
        logger.info("Waiting %ds before triggering attack...", attack_start)
        time.sleep(attack_start)

        logger.info("Triggering attack: %s on h_att1 for %ds", attack_type, attack_duration)
        h_att1.cmd(f"python3 -m traffic_gen.attack_traffic --type {attack_type} --duration {attack_duration} &")
        time.sleep(attack_duration)

        remaining = duration - (attack_start + attack_duration)
        if remaining > 0:
            logger.info("Attack stopped. Cooldown for remaining %ds...", remaining)
            time.sleep(remaining)
    else:
        logger.info("Pure benign scenario. Running for full duration (%ds)...", duration)
        time.sleep(duration)

    # Reset collector run_id
    try:
        with open("/tmp/sdn_run_id.txt", "w", encoding="utf-8") as f:
            f.write("none")
    except OSError:
        pass

    logger.info("Scenario %s complete.", run_id)


def dry_run_simulation(scenario: Dict[str, Any]) -> None:
    """Simulate execution for testing in non-Mininet / Windows environments."""
    logger.info("[Dry-Run] Verified scenario plan: %s - %s (Duration: %ds, Attack: %s)",
                scenario["run_id"], scenario["name"], scenario["duration"], scenario["attack_type"])


def main() -> None:
    parser = argparse.ArgumentParser(description="Traffic Matrix Orchestrator")
    parser.add_argument("--run-id", choices=[s["run_id"] for s in SCENARIOS] + ["all"], default="run_01_sanity")
    parser.add_argument("--dry-run", action="store_true", help="Validate scenario definitions without running Mininet")
    args = parser.parse_args()

    selected = SCENARIOS if args.run_id == "all" else [s for s in SCENARIOS if s["run_id"] == args.run_id]

    for sc in selected:
        if args.dry_run:
            dry_run_simulation(sc)
        else:
            try:
                from mininet.net import Mininet
                from topology.topo_iot import IoTTopology
                topo = IoTTopology()
                net = Mininet(topo=topo)
                net.start()
                execute_scenario_mininet(sc, net)
                net.stop()
            except ImportError:
                logger.warning("Mininet not found. Falling back to dry-run validation.")
                dry_run_simulation(sc)


if __name__ == "__main__":
    main()
