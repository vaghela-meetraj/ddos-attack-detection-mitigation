#!/usr/bin/env python3
"""
Benign Traffic Generator for Mininet IoT Deployment (Phase 1.5).
Generates background telemetry, video streaming, and bursty user web requests.
"""

import argparse
import logging
import random
import socket
import sys
import time
from typing import Optional

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [BenignTraffic] %(message)s"
)
logger = logging.getLogger("BenignTraffic")


def run_sensor_telemetry(
    target_ip: str,
    port: int = 1883,
    interval_sec: float = 1.0,
    duration_sec: float = 60.0
) -> None:
    """
    Simulates periodic lightweight IoT telemetry (MQTT / CoAP style).
    Sends small UDP packets (64 - 256 bytes) at regular intervals.
    """
    logger.info("Starting sensor telemetry to %s:%d every %s s for %s s", target_ip, port, interval_sec, duration_sec)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    start_time = time.time()
    packets_sent = 0

    try:
        while time.time() - start_time < duration_sec:
            # Generate simulated telemetry payload (e.g., temp, humidity, status)
            payload_size = random.randint(64, 256)
            payload = f"sensor_id={random.randint(1, 4)}&temp={20.0 + random.random()*10:.2f}&t={time.time()}".encode("utf-8")
            payload = payload.ljust(payload_size, b"0")

            sock.sendto(payload, (target_ip, port))
            packets_sent += 1

            # Small jitter (+/- 10%)
            jitter = random.uniform(-0.1 * interval_sec, 0.1 * interval_sec)
            time.sleep(max(0.05, interval_sec + jitter))
    except Exception as e:
        logger.error("Sensor telemetry error: %s", e)
    finally:
        sock.close()
        logger.info("Sensor telemetry finished. Total packets sent: %d", packets_sent)


def run_camera_stream(
    target_ip: str,
    port: int = 8554,
    rate_kbps: int = 2500,
    duration_sec: float = 60.0
) -> None:
    """
    Simulates a continuous RTSP/UDP video surveillance stream.
    Streams 1024-byte chunks at approximately rate_kbps.
    """
    logger.info("Starting camera stream to %s:%d at %d kbps for %s s", target_ip, port, rate_kbps, duration_sec)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    chunk_size = 1024
    # Calculate packet delay for desired bandwidth: (bytes/sec) / chunk_size
    bytes_per_sec = (rate_kbps * 1000) / 8
    packets_per_sec = bytes_per_sec / chunk_size
    delay_between_packets = 1.0 / max(1.0, packets_per_sec)

    start_time = time.time()
    packets_sent = 0

    try:
        dummy_frame = b"V" * chunk_size
        while time.time() - start_time < duration_sec:
            sock.sendto(dummy_frame, (target_ip, port))
            packets_sent += 1
            time.sleep(delay_between_packets)
    except Exception as e:
        logger.error("Camera streaming error: %s", e)
    finally:
        sock.close()
        logger.info("Camera stream finished. Total packets sent: %d", packets_sent)


def run_user_browsing(
    target_ip: str,
    port: int = 80,
    duration_sec: float = 60.0
) -> None:
    """
    Simulates bursty smart-home user browsing and dashboard queries.
    Opens periodic TCP sockets and sends HTTP GET requests.
    """
    logger.info("Starting user browsing traffic to %s:%d for %s s", target_ip, port, duration_sec)
    start_time = time.time()
    requests_sent = 0

    while time.time() - start_time < duration_sec:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2.0)
            sock.connect((target_ip, port))
            req = f"GET /api/status?client={random.randint(100, 999)} HTTP/1.1\r\nHost: {target_ip}\r\n\r\n"
            sock.sendall(req.encode("utf-8"))
            try:
                _ = sock.recv(1024)
            except socket.timeout:
                pass
            sock.close()
            requests_sent += 1
        except Exception:
            # Expected if mock server is not listening on port 80 during tests
            pass

        # User think time (bursty interval: 1 to 5 seconds)
        time.sleep(random.uniform(1.0, 5.0))

    logger.info("User browsing finished. Total requests: %d", requests_sent)


def main() -> None:
    parser = argparse.ArgumentParser(description="Benign Traffic Generator for Mininet")
    parser.add_argument("--role", choices=["sensor", "camera", "user"], default="sensor")
    parser.add_argument("--target", default="10.0.0.100", help="Target server IP")
    parser.add_argument("--port", type=int, default=1883, help="Destination port")
    parser.add_argument("--interval", type=float, default=1.0, help="Interval for sensors")
    parser.add_argument("--rate", type=int, default=2500, help="Rate in kbps for camera")
    parser.add_argument("--duration", type=float, default=60.0, help="Run duration in seconds")

    args = parser.parse_args()

    if args.role == "sensor":
        run_sensor_telemetry(args.target, args.port, args.interval, args.duration)
    elif args.role == "camera":
        run_camera_stream(args.target, args.port, args.rate, args.duration)
    elif args.role == "user":
        run_user_browsing(args.target, args.port, args.duration)


if __name__ == "__main__":
    main()
