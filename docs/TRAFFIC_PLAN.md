# Phase 1.5 — Mininet IoT Topology & Traffic Generation Plan

## 1. Network Topology Specification (`topology/topo_iot.py`)

The experimental topology reproduces a typical Smart Home / Industrial IoT edge deployment connected through an OpenFlow 1.3 software switch (`s1` in Mininet) controlled by Ryu.

```mermaid
graph TD
    subgraph IoT_Edge["IoT Edge Devices"]
        Sensors["h_sensor1..4<br/>(10.0.0.1 - 10.0.0.4)"]
        Camera["h_camera1<br/>(10.0.0.5)"]
        User["h_user1<br/>(10.0.0.6)"]
    end

    subgraph Infrastructure["Switching Fabric"]
        S1["OpenFlow 1.3 Switch (s1)<br/>DPID: 0000000000000001"]
    end

    subgraph Adversaries["External / Compromised Nodes"]
        Att1["h_att1 (10.0.0.11)"]
        Att2["h_att2 (10.0.0.12)"]
        Att3["h_att3 (10.0.0.13)"]
    end

    subgraph Victim["Edge Gateway / Core Server"]
        Server["h_server (10.0.0.100)<br/>HTTP (:80), MQTT (:1883)"]
    end

    Sensors -->|10 Mbps, 5ms| S1
    Camera -->|100 Mbps, 2ms| S1
    User -->|100 Mbps, 2ms| S1
    Att1 -->|100 Mbps, 1ms| S1
    Att2 -->|100 Mbps, 1ms| S1
    Att3 -->|100 Mbps, 1ms| S1
    S1 -->|1 Gbps, 1ms| Server
```

---

## 2. Traffic Profiles & Characteristics

### A. Benign Profiles
1. **Periodic IoT Sensors (`h_sensor1` to `h_sensor4`)**:
   - Emulates MQTT and CoAP telemetry (temperature, vibration, humidity).
   - Generates small UDP/TCP packets (64–256 bytes) every 0.5 to 2.0 seconds.
2. **Video Surveillance Streaming (`h_camera1`)**:
   - Continuous RTP/UDP video stream to `h_server:8554` at steady 2–4 Mbps using `iperf3`.
3. **Smart Home User Browsing (`h_user1`)**:
   - Bursty HTTP client (`curl` / Python requests) querying `h_server:80` web dashboard at random 1–10s intervals.

### B. Attack Profiles
1. **TCP SYN Flood**:
   - Generated using `hping3 -S -p 80 --flood --rand-source`.
   - Rapidly overwhelms controller flow installation and fills switch flow tables.
2. **Volumetric UDP Flood**:
   - Generated using `iperf3 -u -b 80M` or `hping3 --udp -p 1883 --flood`.
   - Saturates link bandwidth and switch port buffers.
3. **ICMP Flood**:
   - High-rate echo requests using `hping3 -1 --flood`.
4. **Low-and-Slow / Pulsing Attack**:
   - Low-rate pulsing attack (bursts of 5 seconds at 50 Mbps every 30 seconds) designed to evade static thresholds while degrading service.

---

## 3. The 12-Run Experimental Matrix

Each run outputs a separate CSV file in `data/real_mininet/` accompanied by its `manifest_<run_id>.json`:

| Run ID | Scenario Name | Duration | Traffic Mix & Rate | Target Server Port | Ground Truth Label |
|:---|:---|:---:|:---|:---:|:---:|
| `run_01_sanity` | Collector Sanity Check | 60 s | Pure Benign (Sensors + Camera baseline) | `:80, :1883` | `0` (Benign) |
| `run_02_benign_steady` | Steady IoT Telemetry | 120 s | 4 sensors (MQTT) + 1 camera (2 Mbps) | `:80, :1883` | `0` (Benign) |
| `run_03_benign_bursty` | Bursty Smart Home | 120 s | Sensors + Camera + Bursty User HTTP browsing | `:80, :1883` | `0` (Benign) |
| `run_04_syn_flood_high` | Volumetric TCP SYN Flood | 120 s | Benign background + 10,000 pkts/sec SYN flood | `:80` | `1` during attack |
| `run_05_syn_flood_mod` | Moderate TCP SYN Flood | 120 s | Benign background + 2,000 pkts/sec SYN flood | `:80` | `1` during attack |
| `run_06_udp_flood_high` | Volumetric UDP Flood | 120 s | Benign background + 80 Mbps UDP flood | `:1883` | `1` during attack |
| `run_07_udp_flood_mod` | Moderate UDP Flood | 120 s | Benign background + 20 Mbps UDP flood | `:1883` | `1` during attack |
| `run_08_icmp_flood` | ICMP Echo Request Flood | 120 s | Benign background + `hping3 --icmp --flood` | ICMP | `1` during attack |
| `run_09_icmp_smurf` | Spoofed ICMP Flood | 120 s | Benign background + spoofed IP ICMP flood | ICMP | `1` during attack |
| `run_10_lowrate_pulsing` | Low-Rate Pulsing Flood | 180 s | Benign background + 5s pulse every 25s | `:80` | `1` during pulse |
| `run_11_lowrate_slowloris`| Slow HTTP Starvation | 180 s | Benign background + partial HTTP header holds | `:80` | `1` during attack |
| `run_12_mixed_multi` | Multi-Vector Mixed Attack | 180 s | Benign background + concurrent SYN + UDP floods | `:80, :1883` | `1` during attack |

---

## 4. Execution Workflow & Ground Truth Synchronization

1. **Pre-Run Verification (`run_01_sanity`)**:
   - Run Mininet and Ryu for 60 seconds with benign traffic only.
   - Verify collector writes expected rows ($\sim 12$ rows per flow at 5s polling interval).
   - Verify non-zero variance in `flows`, `tot_dur`, and `Pairflow`.
2. **Automated Run Harness (`traffic_gen/run_traffic_matrix.py`)**:
   - Launches Mininet topology using `IoTTopology` from `topology/topo_iot.py`.
   - Synchronizes `run_id` with Ryu collector by writing to `/tmp/sdn_run_id.txt` (resetting to `"none"` upon completion).
   - Begins benign traffic generation at $t = 0$.
   - Triggers attack tools at $t = 30\text{s}$ and terminates attack at $t = 90\text{s}$ (leaving cooldown window).
   - Flags row intervals during attack activity with ground truth `label = 1`.
3. **Artifact Persistence & Manifest Separation**:
   - Collector saves CSV traces to `data/real_mininet/<run_id>.csv` with metadata columns `timestamp`, `datapath_id`, `run_id`, `label`, `src_ip`, `dst_ip`.
   - Collector saves its own poll telemetry to `data/real_mininet/collector_meta_<run_id>.json`.
   - Orchestrator writes the ground-truth attack manifest to `data/real_mininet/manifest_<run_id>.json` (containing attack time intervals and adversary source IPs).
   - In the collector CSV, `label` is always `0` at runtime and is ignored; offline evaluation applies labels by matching flow `timestamp` and `src_ip` against the orchestrator's ground-truth `manifest_<run_id>.json`, ensuring benign background traffic during attack intervals is not falsely labelled as attack traffic.
