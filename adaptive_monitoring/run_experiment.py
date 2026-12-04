#!/usr/bin/env python3
"""Run a bounded 60-second Mininet monitoring experiment."""
import argparse
import csv
import json
import os
import signal
import subprocess
import time
from datetime import datetime, timezone

from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.link import TCLink
from mininet.log import setLogLevel, info

try:
    from adaptive_monitoring.logic import aggregate_iperf_logs, compute_sampler_throughput_mbps
    from adaptive_monitoring.topology import AdaptiveTopo
except ImportError:
    from logic import aggregate_iperf_logs, compute_sampler_throughput_mbps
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


def clean_system():
    """Kill lingering traffic generators and remove stale OVS bridges/veth pairs."""
    for proc in ("iperf3", "ping", "hping3"):
        try:
            subprocess.run(["killall", "-9", proc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["pkill", "-9", "-f", proc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass
    for i in range(1, 7):
        try:
            subprocess.run(["ovs-vsctl", "--if-exists", "del-br", "s%d" % i], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass
    try:
        res = subprocess.run(["ip", "-o", "link", "show"], stdout=subprocess.PIPE, text=True)
        for line in res.stdout.splitlines():
            parts = line.split(":")
            if len(parts) >= 2:
                intf = parts[1].strip().split("@")[0]
                if any(intf.startswith(p) for p in ("s1-", "s2-", "s3-", "s4-", "s5-", "s6-", "h1-", "h2-", "h3-", "h4-")):
                    subprocess.run(["ip", "link", "delete", intf], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass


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
    parser.add_argument("--duration", type=int, default=30)
    parser.add_argument("--capacity-mbps", type=float, default=10.0)
    parser.add_argument("--burst-duration", type=int, default=None)
    parser.add_argument("--gate-only", action="store_true")
    args = parser.parse_args()
    if args.duration < 20 or args.duration > 120:
        parser.error("duration must be between 20 and 120 seconds")
    if args.capacity_mbps <= 0:
        parser.error("capacity-mbps must be positive")
    if not args.run_id.replace("_", "").replace("-", "").replace(".", "").isalnum():
        parser.error("run-id may contain only letters, digits, underscore, dash, and dot")
    cap_mbps = float(args.capacity_mbps)
    cap_bps = cap_mbps * 1000000.0
    output = os.path.join(ROOT, "results", args.run_id)
    os.makedirs(output, exist_ok=True)
    try:
        os.chmod(output, 0o777)
        os.chmod(os.path.join(ROOT, "results"), 0o777)
    except Exception:
        pass

    clean_system()

    handles = []
    net = None
    start_wall = datetime.now(timezone.utc).isoformat()
    start_mono = time.monotonic()
    if args.duration <= 30:
        burst_time = 10.0
        burst_len = 8
        ramp_t1 = 10.0
        ramp_t2 = 20.0
    elif args.duration <= 45:
        burst_time = 15.0
        burst_len = 8
        ramp_t1 = 15.0
        ramp_t2 = 30.0
    else:
        burst_time = 20.0
        burst_len = 10
        ramp_t1 = 20.0
        ramp_t2 = 40.0
    if args.burst_duration is not None:
        burst_len = max(2, min(args.duration - 2, int(args.burst_duration)))
    onset = None if args.pattern == "stable" else (burst_time if args.pattern == "burst" else ramp_t2)
    # Put controller into warmup state while Mininet boots and installs flows
    warmup_config = {"run_id": None, "status": "warmup"}
    with open(CONFIG, "w") as stream:
        json.dump(warmup_config, stream)
    try:
        net = Mininet(topo=AdaptiveTopo(bw_mbps=cap_mbps), controller=None, link=TCLink, autoSetMacs=True, build=False)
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

        # Clean any lingering traffic processes on hosts before starting servers
        for host_name in ("h1", "h2", "h3", "h4"):
            net.get(host_name).cmd("killall -9 iperf3 ping hping3 2>/dev/null || true")

        # Start iPerf3 servers on h3: 5201 (baseline), 5202 (ramp stage 2), 5203 (burst / ramp stage 3)
        for port in ("5201", "5202", "5203"):
            handles.append(net.get("h3").popen(["iperf3", "-s", "-p", port]))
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

        # Warmup and connectivity verified. Synchronize experiment clocks.
        base_start = time.monotonic()
        start_wall = datetime.now(timezone.utc).isoformat()
        active_config = {
            "run_id": args.run_id,
            "strategy": args.strategy,
            "pattern": args.pattern,
            "capacity_mbps": cap_mbps,
            "burst_duration_sec": burst_len,
            "status": "running",
            "start_mono": base_start,
            "start_wall": start_wall
        }
        with open(CONFIG, "w") as stream:
            json.dump(active_config, stream)

        sampler_path = "/sys/class/net/s2-eth2/statistics/tx_bytes"
        sampler_csv = os.path.join(output, "sampler_100ms.csv")
        with open(sampler_csv, "w", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["elapsed_sec", "tx_bytes", "utilization_100ms"])
            previous = read_bytes(sampler_path)
            last = base_start
            current = net.get("h1")

            iperf_base_log = open(os.path.join(output, "iperf_baseline.log"), "w")
            handles.append(iperf_base_log)
            iperf_burst_log = open(os.path.join(output, "iperf_burst.log"), "w")
            handles.append(iperf_burst_log)
            iperf_ramp_log = open(os.path.join(output, "iperf_ramp.log"), "w")
            handles.append(iperf_ramp_log)

            def launch(rate, seconds, port=5201, out_file=iperf_base_log):
                command = ["iperf3", "-c", "10.0.0.3", "-u", "-b", "%gM" % rate, "-t", str(seconds), "-p", str(port), "-l", "1400"]
                p = current.popen(command, stdout=out_file, stderr=out_file)
                handles.append(p)
                return p

            # Baseline traffic: 20% for ramp, 30% for stable/burst
            base_rate = round((0.2 if args.pattern == "ramp" else 0.3) * cap_mbps, 2)
            burst_rate = round(0.7 * cap_mbps, 2)
            ramp_rate2 = round(0.4 * cap_mbps, 2)
            ramp_rate3 = round(0.3 * cap_mbps, 2)
            launch(base_rate, max(1, args.duration - 1), port=5201, out_file=iperf_base_log)

            burst_launched = False
            ramp_stage2_launched = False
            ramp_stage3_launched = False

            last_flush = time.monotonic()
            while time.monotonic() - base_start < args.duration:
                elapsed = time.monotonic() - base_start
                # Burst: +70% on secondary port 5203 (Total = 100% bottleneck saturation)
                if args.pattern == "burst" and not burst_launched and elapsed >= burst_time:
                    launch(burst_rate, min(burst_len, max(1, int(args.duration - elapsed - 1))), port=5203, out_file=iperf_burst_log)
                    burst_launched = True

                # Ramp Stage 2: +40% on port 5202 at t=ramp_t1 (Total = 60% warning threshold)
                if args.pattern == "ramp" and not ramp_stage2_launched and elapsed >= ramp_t1:
                    rem = max(1, int(args.duration - elapsed - 1))
                    launch(ramp_rate2, rem, port=5202, out_file=iperf_ramp_log)
                    ramp_stage2_launched = True

                # Ramp Stage 3: +30% on port 5203 at t=ramp_t2 (Total = 90% congestion saturation)
                if args.pattern == "ramp" and not ramp_stage3_launched and elapsed >= ramp_t2:
                    rem = max(1, int(args.duration - elapsed - 1))
                    launch(ramp_rate3, rem, port=5203, out_file=iperf_burst_log)
                    ramp_stage3_launched = True

                now = time.monotonic()
                if now - last >= 0.1:
                    value = read_bytes(sampler_path)
                    util = max(0.0, (value - previous) * 8.0 / (now - last) / cap_bps)
                    writer.writerow([round(elapsed, 3), value, round(util, 5)])
                    if now - last_flush >= 2.0:
                        stream.flush()
                        last_flush = now
                    previous, last = value, now
                time.sleep(0.1)

        # Allow iperf3 clients to finish writing final receiver summaries
        time.sleep(1.0)
        for fh in (iperf_base_log, iperf_burst_log, iperf_ramp_log):
            try:
                fh.flush()
            except Exception:
                pass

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
        observed_onset_sec = None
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
            except Exception:
                pass

        # Extract ground-truth physical onset and bottleneck throughput from 100ms sampler
        sampler_csv_path = os.path.join(output, "sampler_100ms.csv")
        bottleneck_throughput_mbps = compute_sampler_throughput_mbps(sampler_csv_path)
        if os.path.isfile(sampler_csv_path):
            try:
                with open(sampler_csv_path, "r") as sf:
                    s_reader = csv.DictReader(sf)
                    for s_row in s_reader:
                        if float(s_row.get("utilization_100ms", 0.0)) >= 0.80:
                            observed_onset_sec = float(s_row.get("elapsed_sec", 0.0))
                            break
            except Exception:
                pass

        # Parse achieved throughput and UDP loss from iperf3 logs
        iperf_contents = []
        for lname in ("iperf_baseline.log", "iperf_burst.log", "iperf_ramp.log"):
            lpath = os.path.join(output, lname)
            if os.path.isfile(lpath):
                try:
                    with open(lpath, "r") as lf:
                        iperf_contents.append(lf.read())
                except Exception:
                    pass
        iperf_agg = aggregate_iperf_logs(iperf_contents, duration_sec=float(args.duration))
        throughput_mbps = iperf_agg.get("throughput_mbps")
        if throughput_mbps is None:
            throughput_mbps = bottleneck_throughput_mbps
        iperf_loss_pct = iperf_agg.get("iperf_loss_pct")

        # Compute latency against ground-truth physical onset (fallback to schedule if sampler unavailable)
        onset_ref = observed_onset_sec if observed_onset_sec is not None else onset
        if onset_ref is not None and detected_sec is not None:
            detection_latency_sec = max(0.0, round(detected_sec - onset_ref, 3))

        manifest = {
            "run_id": args.run_id,
            "strategy": args.strategy,
            "pattern": args.pattern,
            "duration_sec": args.duration,
            "capacity_mbps": cap_mbps,
            "burst_duration_sec": burst_len,
            "start_utc": start_wall,
            "scheduled_onset_sec": onset,
            "observed_onset_sec": observed_onset_sec,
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
                "observed_onset_sec": observed_onset_sec,
                "detected_sec": detected_sec,
                "detected": detected_sec is not None,
                "detection_latency_sec": detection_latency_sec,
                "throughput_mbps": throughput_mbps,
                "bottleneck_throughput_mbps": bottleneck_throughput_mbps,
                "iperf_loss_pct": iperf_loss_pct,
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
        clean_system()


if __name__ == "__main__":
    setLogLevel("info")
    main()
