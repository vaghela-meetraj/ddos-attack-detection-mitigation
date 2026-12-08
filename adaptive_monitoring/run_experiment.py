#!/usr/bin/env python3
"""Run a bounded 60-second Mininet monitoring experiment."""
import argparse
import csv
import glob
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
    from adaptive_monitoring.logic import (
        ALL_PATTERNS,
        CONGESTION_THRESHOLD,
        aggregate_iperf_logs,
        compute_sampler_throughput_mbps,
        evaluate_threshold_metrics,
        pattern_streams,
        scheduled_episodes,
    )
    from adaptive_monitoring.topology import AdaptiveTopo
except ImportError:
    from logic import (
        ALL_PATTERNS,
        CONGESTION_THRESHOLD,
        aggregate_iperf_logs,
        compute_sampler_throughput_mbps,
        evaluate_threshold_metrics,
        pattern_streams,
        scheduled_episodes,
    )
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
    parser.add_argument("--pattern", choices=ALL_PATTERNS, required=True)
    parser.add_argument("--duration", type=int, default=30)
    parser.add_argument("--capacity-mbps", type=float, default=10.0)
    parser.add_argument("--burst-duration", type=int, default=None)
    parser.add_argument("--congestion-threshold", type=float, default=CONGESTION_THRESHOLD, help="Fraction of capacity treated as congestion (e.g. 0.60 for 6 Mbps, 0.80 for 8 Mbps)")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for random_mix traffic schedule")
    parser.add_argument("--gate-only", action="store_true")
    args = parser.parse_args()
    if args.duration < 20 or args.duration > 120:
        parser.error("duration must be between 20 and 120 seconds")
    if args.capacity_mbps <= 0:
        parser.error("capacity-mbps must be positive")
    if not args.run_id.replace("_", "").replace("-", "").replace(".", "").isalnum():
        parser.error("run-id may contain only letters, digits, underscore, dash, and dot")
    if not 0.05 < float(args.congestion_threshold) <= 1.0:
        parser.error("congestion-threshold must be in (0.05, 1.0]")
    cong_thr = float(args.congestion_threshold)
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
    sched_eps = scheduled_episodes(
        args.pattern,
        run_start_ts=0.0,
        capacity_mbps=cap_mbps,
        threshold=cong_thr,
        duration_sec=float(args.duration),
        burst_duration=args.burst_duration,
        seed=args.seed,
    )
    onset = sched_eps[0][0] if sched_eps else None
    streams = pattern_streams(
        args.pattern,
        duration_sec=float(args.duration),
        capacity_mbps=cap_mbps,
        burst_duration=args.burst_duration,
        seed=args.seed,
    )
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

        # Start iPerf3 servers on h3 across ports 5201..5206 for segmented/incast/mice traffic
        for port in ("5201", "5202", "5203", "5204", "5205", "5206"):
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
            "congestion_threshold": cong_thr,
            "seed": args.seed,
            "scheduled_streams": streams,
            "burst_duration_sec": args.burst_duration if args.burst_duration is not None else 8,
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

            iperf_logs = []
            launched = [False] * len(streams)

            def launch_stream(spec, seconds, out_file):
                command = [
                    "iperf3", "-c", "10.0.0.3", "-u",
                    "-b", "%gM" % spec["rate_mbps"],
                    "-t", str(seconds),
                    "-p", str(spec["port"]),
                    "-l", "1400",
                ]
                p = net.get(spec["host"]).popen(command, stdout=out_file, stderr=out_file)
                handles.append(p)
                return p

            last_flush = time.monotonic()
            while time.monotonic() - base_start < args.duration:
                elapsed = time.monotonic() - base_start
                for idx, spec in enumerate(streams):
                    if not launched[idx] and elapsed >= spec["start_sec"]:
                        seg_sec = max(1, int(round(spec["end_sec"] - elapsed)))
                        rem_cap = max(1, int(args.duration - elapsed - 0.5))
                        log_name = "iperf_%02d_%s.log" % (idx, spec["role"])
                        lfh = open(os.path.join(output, log_name), "w")
                        handles.append(lfh)
                        iperf_logs.append(lfh)
                        launch_stream(spec, min(seg_sec, rem_cap), lfh)
                        launched[idx] = True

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
        for fh in iperf_logs:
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
        ctrl_rows = []
        sampler_rows = []
        ctrl_csv = os.path.join(output, "controller_samples.csv")
        if os.path.isfile(ctrl_csv):
            try:
                with open(ctrl_csv, "r") as cf:
                    reader = csv.DictReader(cf)
                    for row in reader:
                        ctrl_rows.append(row)
                        total_requests = int(row.get("stats_requests", 0))
                        total_replies = int(row.get("stats_replies", 0))
                        cpu_seconds = float(row.get("cpu_seconds", 0.0))
                        u = float(row.get("utilization", 0.0))
                        if detected_sec is None and u >= cong_thr:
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
                        sampler_rows.append(s_row)
                        if observed_onset_sec is None and float(s_row.get("utilization_100ms", 0.0)) >= cong_thr:
                            observed_onset_sec = float(s_row.get("elapsed_sec", 0.0))
            except Exception:
                pass

        threshold_eval = {
            "0.60": evaluate_threshold_metrics(ctrl_rows, sampler_rows, threshold=0.60),
            "0.80": evaluate_threshold_metrics(ctrl_rows, sampler_rows, threshold=0.80),
        }

        # Parse achieved throughput and UDP loss across all iperf3 segment logs
        iperf_contents = []
        for lpath in sorted(glob.glob(os.path.join(output, "iperf_*.log"))):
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
            "congestion_threshold": cong_thr,
            "seed": args.seed,
            "scheduled_streams": streams,
            "burst_duration_sec": args.burst_duration if args.burst_duration is not None else 8,
            "start_utc": start_wall,
            "scheduled_onset_sec": onset,
            "observed_onset_sec": observed_onset_sec,
            "attack_stop_sec": (sched_eps[-1][1] if sched_eps else None),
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
                "threshold_eval": threshold_eval,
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
