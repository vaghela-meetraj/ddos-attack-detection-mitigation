#!/usr/bin/env python3
"""Run a bounded 60-second Mininet monitoring experiment."""
import argparse
import csv
import json
import os
import signal
import time
from datetime import datetime, timezone

from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.link import TCLink
from mininet.log import setLogLevel, info

from topology import AdaptiveTopo

ROOT = os.path.dirname(os.path.abspath(__file__))
CONFIG = "/tmp/adm_config.json"
RUN_ID_FILE = "/tmp/sdn_run_id.txt"


def read_bytes(path):
    try:
        with open(path, "r") as stream:
            return int(stream.read().strip())
    except (IOError, ValueError):
        return 0


def terminate_helpers(handles):
    for handle in handles:
        try:
            if handle.poll() is None:
                handle.terminate()
        except Exception as error:
            info("helper terminate failed: %s\n" % error)
    for handle in handles:
        try:
            if handle.poll() is None:
                handle.wait(timeout=2)
        except Exception:
            try:
                handle.kill()
                handle.wait(timeout=2)
            except Exception as error:
                info("helper kill failed: %s\n" % error)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--strategy", choices=("fixed_0.5", "fixed_1", "fixed_2", "threshold", "adaptive"), required=True)
    parser.add_argument("--pattern", choices=("stable", "burst", "ramp"), required=True)
    parser.add_argument("--duration", type=int, default=60)
    parser.add_argument("--gate-only", action="store_true")
    args = parser.parse_args()
    if args.duration != 60:
        parser.error("duration is fixed at 60 seconds")
    if not args.run_id.replace("_", "").replace("-", "").isalnum():
        parser.error("run-id may contain only letters, digits, underscore, and dash")
    output = os.path.join(ROOT, "results", args.run_id)
    os.makedirs(output, exist_ok=True)
    handles = []
    net = None
    start_wall = datetime.now(timezone.utc).isoformat()
    start_mono = time.monotonic()
    onset = None if args.pattern == "stable" else (20.0 if args.pattern == "burst" else 40.0 * 7.0 / 9.0)
    config = {"run_id": args.run_id, "strategy": args.strategy, "pattern": args.pattern}
    with open(CONFIG, "w") as stream:
        json.dump(config, stream)
    try:
        net = Mininet(topo=AdaptiveTopo(), controller=None, link=TCLink, autoSetMacs=True, build=False)
        net.addController("c0", controller=RemoteController, ip="127.0.0.1", port=6633)
        net.build()
        net.start()
        net.staticArp()
        for host in ("h1", "h2", "h3", "h4"):
            net.get(host).cmd("ip link set lo up")
        # Wait for primary path ARP and forwarding before recording experiment traffic.
        ping = net.get("h1").popen(["ping", "-c", "1", "-W", "3", "10.0.0.3"])
        handles.append(ping)
        if ping.wait(timeout=5) != 0:
            raise RuntimeError("primary-path ping h1->h3 failed")
        flow_dump = net.get("s1").cmd("ovs-ofctl -O OpenFlow13 dump-flows s1")
        if flow_dump.count("priority=100") < 2:
            raise RuntimeError("primary forwarding flows missing on s1")
        if args.gate_only:
            print("PRIMARY_FLOW_GATE_PASS", flush=True)
            return
        for host, port in (("h3", "5201"), ("h4", "5202")):
            handles.append(net.get(host).popen(["iperf3", "-s", "-p", port]))
        time.sleep(1)
        handles.append(net.get("h2").popen(["ping", "-i", "1", "-c", "60", "10.0.0.4"]))
        sampler_path = "/sys/class/net/s2-eth2/statistics/tx_bytes"
        sampler_csv = os.path.join(output, "sampler_100ms.csv")
        with open(sampler_csv, "w", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["elapsed_sec", "tx_bytes", "utilization_100ms"])
            previous = read_bytes(sampler_path)
            last = time.monotonic()
            base_start = last
            current = net.get("h1")
            def launch(rate, seconds):
                command = ["iperf3", "-c", "10.0.0.3", "-u", "-b", "%dM" % rate, "-t", str(seconds), "-p", "5201"]
                handles.append(current.popen(command))
            launch(1 if args.pattern == "ramp" else 3, args.duration if args.pattern != "ramp" else 1)
            next_ramp = 1
            while time.monotonic() - base_start < args.duration:
                elapsed = time.monotonic() - base_start
                if args.pattern == "burst" and 20 <= elapsed < 20.2:
                    launch(7, 10)
                if args.pattern == "ramp" and elapsed >= next_ramp and next_ramp < 40:
                    rate = min(10, 1 + int(9 * next_ramp / 40.0))
                    launch(rate, 1)
                    next_ramp += 1
                now = time.monotonic()
                if now - last >= 0.1:
                    value = read_bytes(sampler_path)
                    util = max(0.0, (value - previous) * 8.0 / (now - last) / 10000000.0)
                    writer.writerow([round(elapsed, 3), value, round(util, 5)])
                    stream.flush()
                    previous, last = value, now
                time.sleep(0.02)
        manifest = {"run_id": args.run_id, "strategy": args.strategy, "pattern": args.pattern,
                    "duration_sec": args.duration, "capacity_mbps": 10, "start_utc": start_wall,
                    "scheduled_onset_sec": onset, "attack_stop_sec": (30.0 if args.pattern == "burst" else args.duration if args.pattern == "ramp" else None),
                    "bottleneck": "s2-eth2", "controller_samples": "controller_samples.csv",
                    "sampler_samples": "sampler_100ms.csv"}
        with open(os.path.join(output, "manifest.json"), "w") as stream:
            json.dump(manifest, stream, indent=2)
        print("RUN_COMPLETE %s pattern=%s strategy=%s" % (args.run_id, args.pattern, args.strategy), flush=True)
    finally:
        try:
            with open(RUN_ID_FILE, "w") as stream:
                stream.write("none\n")
        except Exception as error:
            info("run_id reset failed: %s\n" % error)
        try:
            with open(CONFIG, "w") as stream:
                json.dump({"run_id": None}, stream)
        except Exception as error:
            info("config reset failed: %s\n" % error)
        terminate_helpers(handles)
        if net is not None:
            try:
                net.stop()
            except Exception as error:
                info("net.stop failed: %s\n" % error)


if __name__ == "__main__":
    setLogLevel("info")
    main()
