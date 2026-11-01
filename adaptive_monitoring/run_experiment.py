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
    """Fast non-blocking process termination to prevent cell timeouts."""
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
    try:
        os.chmod(output, 0o777)
        os.chmod(os.path.join(ROOT, "results"), 0o777)
    except Exception:
        pass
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
        net.addController("c0", controller=RemoteController, ip="127.0.0.1", port=6653)
        net.build()
        net.start()
        net.staticArp()
        time.sleep(3.0)  # Allow OpenFlow 1.3 switch handshake and rule installation
        for host in ("h1", "h2", "h3", "h4"):
            net.get(host).cmd("ip link set lo up")

        # Verify primary path connectivity with up to 3 retries
        ping_passed = False
        for attempt in range(1, 4):
            ping = net.get("h1").popen(["ping", "-c", "1", "-W", "2", "10.0.0.3"])
            handles.append(ping)
            if ping.wait(timeout=3) == 0:
                ping_passed = True
                break
            time.sleep(1.0)
        if not ping_passed:
            raise RuntimeError("primary-path ping h1->h3 failed after 3 attempts")

        # Check installed flows with retry
        flows_ready = False
        for _ in range(5):
            flow_dump = net.get("s1").cmd("ovs-ofctl -O OpenFlow13 dump-flows s1")
            if flow_dump.count("priority=100") >= 2:
                flows_ready = True
                break
            time.sleep(0.5)
        if not flows_ready:
            raise RuntimeError("primary forwarding flows missing on s1")
        if args.gate_only:
            print("PRIMARY_FLOW_GATE_PASS", flush=True)
            return

        # Start iPerf3 servers: h3 port 5201 (baseline), h3 port 5203 (burst), h4 port 5202
        for host, port in (("h3", "5201"), ("h3", "5203"), ("h4", "5202")):
            handles.append(net.get(host).popen(["iperf3", "-s", "-p", port]))
        time.sleep(1.0)

        # Background ping to measure End-to-End Delay and Packet Loss (Proposal Section 7)
        ping_log_path = os.path.join(output, "ping_delay.log")
        ping_log_fh = open(ping_log_path, "w")
        handles.append(ping_log_fh)
        ping_proc = net.get("h2").popen(
            ["ping", "-i", "1", "-c", str(args.duration), "10.0.0.4"],
            stdout=ping_log_fh,
            stderr=ping_log_fh
        )
        handles.append(ping_proc)

        sampler_path = "/sys/class/net/s2-eth2/statistics/tx_bytes"
        sampler_csv = os.path.join(output, "sampler_100ms.csv")
        with open(sampler_csv, "w", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["elapsed_sec", "tx_bytes", "utilization_100ms"])
            previous = read_bytes(sampler_path)
            last = time.monotonic()
            base_start = last
            current = net.get("h1")

            iperf_base_log = open(os.path.join(output, "iperf_baseline.log"), "w")
            handles.append(iperf_base_log)
            iperf_burst_log = open(os.path.join(output, "iperf_burst.log"), "w")
            handles.append(iperf_burst_log)

            def launch(rate, seconds, port=5201, out_file=iperf_base_log):
                command = ["iperf3", "-c", "10.0.0.3", "-u", "-b", "%dM" % rate, "-t", str(seconds), "-p", str(port)]
                p = current.popen(command, stdout=out_file, stderr=out_file)
                handles.append(p)
                return p

            # Launch baseline traffic (3 Mbps for stable/burst, 1 Mbps for ramp)
            launch(1 if args.pattern == "ramp" else 3, args.duration, port=5201, out_file=iperf_base_log)

            burst_launched = False
            ramp_step = 1

            last_flush = time.monotonic()
            while time.monotonic() - base_start < args.duration:
                elapsed = time.monotonic() - base_start
                # Burst: +7 Mbps on secondary port 5203 at t=20 for 10s (Total = 10 Mbps bottleneck saturation)
                if args.pattern == "burst" and not burst_launched and elapsed >= 20.0:
                    launch(7, 10, port=5203, out_file=iperf_burst_log)
                    burst_launched = True

                # Ramp: step-up traffic in 4-second intervals
                if args.pattern == "ramp" and elapsed >= ramp_step * 4.0 and ramp_step <= 9:
                    launch(ramp_step, 4, port=5203, out_file=iperf_burst_log)
                    ramp_step += 1

                now = time.monotonic()
                if now - last >= 0.1:
                    value = read_bytes(sampler_path)
                    util = max(0.0, (value - previous) * 8.0 / (now - last) / 10000000.0)
                    writer.writerow([round(elapsed, 3), value, round(util, 5)])
                    if now - last_flush >= 1.0:
                        stream.flush()
                        last_flush = now
                    previous, last = value, now
                time.sleep(0.08)

        # Parse metrics from logs
        ping_loss_pct = 0.0
        ping_avg_rtt_ms = 0.0
        try:
            ping_log_fh.flush()
            with open(ping_log_path, "r") as pf:
                content = pf.read()
                for line in content.splitlines():
                    if "packet loss" in line:
                        parts = line.split(",")
                        for part in parts:
                            if "packet loss" in part:
                                ping_loss_pct = float(part.replace("% packet loss", "").strip())
                    if "min/avg/max" in line or "rtt " in line:
                        rtt_parts = line.split("=")[1].strip().split("/")
                        if len(rtt_parts) >= 2:
                            ping_avg_rtt_ms = float(rtt_parts[1])
        except Exception:
            pass

        # Parse controller detection and overhead
        detected_sec = None
        detection_latency_sec = None
        total_requests = 0
        total_replies = 0
        cpu_seconds = 0.0
        ctrl_csv = os.path.join(output, "controller_samples.csv")
        if os.path.isfile(ctrl_csv):
            try:
                with open(ctrl_csv, "r") as cf:
                    reader = csv.DictReader(cf)
                    for row in reader:
                        total_requests = int(row.get("stats_requests", 0))
                        total_replies = int(row.get("stats_replies", 0))
                        cpu_seconds = float(row.get("cpu_seconds", 0.0))
                        u = float(row.get("utilization", 0.0))
                        if detected_sec is None and u >= 0.80:
                            detected_sec = float(row.get("elapsed_sec", 0.0))
                if onset is not None and detected_sec is not None:
                    detection_latency_sec = round(detected_sec - onset, 3)
            except Exception:
                pass

        manifest = {
            "run_id": args.run_id,
            "strategy": args.strategy,
            "pattern": args.pattern,
            "duration_sec": args.duration,
            "capacity_mbps": 10,
            "start_utc": start_wall,
            "scheduled_onset_sec": onset,
            "attack_stop_sec": (30.0 if args.pattern == "burst" else args.duration if args.pattern == "ramp" else None),
            "bottleneck": "s2-eth2",
            "controller_samples": "controller_samples.csv",
            "sampler_samples": "sampler_100ms.csv",
            "metrics": {
                "stats_requests": total_requests,
                "stats_replies": total_replies,
                "total_messages": total_requests + total_replies,
                "cpu_seconds": cpu_seconds,
                "scheduled_onset_sec": onset,
                "detected_sec": detected_sec,
                "detection_latency_sec": detection_latency_sec,
                "ping_loss_pct": ping_loss_pct,
                "ping_avg_rtt_ms": ping_avg_rtt_ms,
            }
        }
        with open(os.path.join(output, "manifest.json"), "w") as stream:
            json.dump(manifest, stream, indent=2)
        print("RUN_COMPLETE %s pattern=%s strategy=%s requests=%d latency=%s loss=%.1f%% delay=%.2fms" % (
            args.run_id, args.pattern, args.strategy, total_requests, str(detection_latency_sec), ping_loss_pct, ping_avg_rtt_ms
        ), flush=True)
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
