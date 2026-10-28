#!/usr/bin/env python3
"""Create deterministic fake Phase 1.5 inputs outside the real-data directory."""
import argparse
import csv
import json
import os

RUNS = [
    ("run_01_sanity", "none"), ("run_02_benign_steady", "none"),
    ("run_03_benign_bursty", "none"), ("run_04_syn_flood_high", "syn"),
    ("run_05_syn_flood_mod", "syn"), ("run_06_udp_flood_high", "udp"),
    ("run_07_udp_flood_mod", "udp"), ("run_08_icmp_flood", "icmp"),
    ("run_09_icmp_smurf", "icmp_spoof"), ("run_10_lowrate_pulsing", "lowrate"),
    ("run_11_lowrate_slowloris", "slowloris"), ("run_12_mixed_multi", "mixed")]
FEATURES = ["pktcount", "bytecount", "dur", "dur_nsec", "tot_dur", "flows", "packetins", "pktperflow", "byteperflow", "pktrate", "Pairflow", "Protocol", "port_no", "tx_bytes", "rx_bytes", "tx_kbps", "rx_kbps", "tot_kbps"]
COLUMNS = FEATURES + ["timestamp", "datapath_id", "src_ip", "dst_ip", "label"]
BENIGN = ["10.0.0.%d" % i for i in range(1, 7)]

def create(output):
    os.makedirs(output, exist_ok=True)
    for number, (run_id, attack) in enumerate(RUNS):
        base = 1800000000 + number * 10000
        start, stop = (base + 20, base + 80) if attack != "none" else (None, None)
        rows = []
        for i in range(20):
            in_attack = attack != "none" and start <= base + i * 5 <= stop
            src = "10.0.0.12" if in_attack and attack == "icmp_spoof" else "10.0.0.11" if in_attack else BENIGN[i % len(BENIGN)]
            dst = "10.0.0.100" if i % 2 == 0 or in_attack else BENIGN[(i + 1) % len(BENIGN)]
            proto = ["TCP", "UDP", "ICMP"][i % 3]
            dur, ns = 0, i * 100000000
            row = {"pktcount": 10 + i, "bytecount": 1000 + i * 100, "dur": dur, "dur_nsec": ns, "tot_dur": dur * 1000000000 + ns, "flows": 1 + i % 4, "packetins": i * 2, "pktperflow": 4 + i, "byteperflow": 500 + i * 10, "pktrate": i + 1, "Pairflow": 1 if i % 2 else 0, "Protocol": proto, "port_no": {"TCP": 80, "UDP": 1883, "ICMP": 0}[proto], "tx_bytes": 10000 + i * 200, "rx_bytes": 8000 + i * 150, "tx_kbps": 20 + i, "rx_kbps": 15 + i, "tot_kbps": 35 + i, "timestamp": base + i * 5, "datapath_id": "0000000000000001", "src_ip": src, "dst_ip": dst, "label": 0}
            if i == 1: row["tx_kbps"] = ""
            if i == 2: row["rx_kbps"] = ""
            if i == 3: row["tot_kbps"] = ""
            rows.append(row)
        with open(os.path.join(output, run_id + ".csv"), "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=COLUMNS)
            writer.writeheader(); writer.writerows(rows)
        manifest = {"run_id": run_id, "attack_type": attack, "attacker_ips": ["10.0.0.11", "10.0.0.12"] if attack == "icmp_spoof" else (["10.0.0.11"] if attack != "none" else []), "victim_ip": "10.0.0.100", "benign_ips": BENIGN, "attack_start_ts": start, "attack_stop_ts": stop, "poll_sec": 5, "duration": 100, "run_start_ts": base, "run_stop_ts": base + 100}
        with open(os.path.join(output, "manifest_" + run_id + ".json"), "w", encoding="utf-8") as handle:
            json.dump(manifest, handle, indent=2); handle.write(chr(10))
    print("Created %d fake CSV/manifest pairs in %s" % (len(RUNS), os.path.abspath(output)))

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", required=True)
    args = parser.parse_args()
    create(args.output_dir)
