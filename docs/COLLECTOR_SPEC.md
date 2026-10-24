# OpenFlow Switch Statistics Collector Specification

## 1. Overview & Architecture

The collector module (`controller/stats_collector.py`) runs as a Ryu OpenFlow 1.3 application (`app_manager.RyuApp`). Its primary responsibility is periodically polling OpenFlow switches, collecting flow and port statistics, deriving 18 Kaggle-compatible network features in real time, and recording them to structured CSV files for offline and online validation.

```mermaid
sequenceDiagram
    autonumber
    participant Ryu as Ryu Controller (stats_collector.py)
    participant Switch as OpenFlow Switch (s1)
    
    loop Every POLL_INTERVAL_SEC (5s)
        Ryu->>Switch: OFPFlowStatsRequest(s1)
        Ryu->>Switch: OFPPortStatsRequest(s1)
        Switch-->>Ryu: OFPFlowStatsReply (Flow entries, packet/byte counts, durations)
        Switch-->>Ryu: OFPPortStatsReply (Port rx/tx counters)
        Note over Ryu: Correlate flow & port stats,<br/>compute delta rates (pktrate, kbps),<br/>query PacketIn window counter
        Ryu->>Ryu: Write row to data/real_mininet/<run_id>.csv
    end
```

---

## 2. Feature Mapping & Derivation Engine

Every poll interval generates feature rows strictly conforming to `configs/feature_schema_kaggle.json`:

| Feature | Type | Source / Event | Derivation Formula & Computation Details |
|:---|:---:|:---|:---|
| `pktcount` | `int` | `EventOFPFlowStatsReply` | Raw flow counter: `flow.packet_count`. Total packets matched by the flow entry. |
| `bytecount` | `int` | `EventOFPFlowStatsReply` | Raw flow counter: `flow.byte_count`. Total bytes matched by the flow entry. |
| `dur` | `int` | `EventOFPFlowStatsReply` | Flow active time in whole seconds: `flow.duration_sec`. |
| `dur_nsec` | `int` | `EventOFPFlowStatsReply` | Sub-second remainder duration in nanoseconds: `flow.duration_nsec`. |
| `tot_dur` | `float` | `EventOFPFlowStatsReply` | High-precision total duration: `float(flow.duration_sec) + float(flow.duration_nsec) / 1e9`. |
| `flows` | `int` | `EventOFPFlowStatsReply` | Total active flows currently installed on the switch: `len(msg.body)`. |
| `packetins` | `int` | `EventOFPPacketIn` | Number of `PacketIn` events intercepted by the controller during the last polling window. Counter is atomically reset at the start of each poll window. |
| `pktperflow` | `int` | Derived | Average packets per active flow: `int(flow.packet_count / max(1, len(msg.body)))`. |
| `byteperflow` | `int` | Derived | Average bytes per active flow: `int(flow.byte_count / max(1, len(msg.body)))`. |
| `pktrate` | `int` | Derived + Cached | Packet transmission rate: `int((flow.packet_count - prev_packet_count) / max(0.001, delta_t))`. Looked up from controller flow cache. |
| `Pairflow` | `int` | Derived | Bidirectional flow indicator (`1` or `0`). Set to `1` if a complementary reverse flow exists in the switch table (`dst_ip == flow.src_ip`, `src_ip == flow.dst_ip`, `dst_port == flow.src_port`). |
| `Protocol` | `string` | OpenFlow Match | Network protocol string: `"TCP"` (IP proto 6), `"UDP"` (IP proto 17), `"ICMP"` (IP proto 1), or `"OTHER"`. |
| `port_no` | `int` | OpenFlow Match / Port | Switch physical ingress/egress port number associated with the flow: `flow.match['in_port']`. |
| `tx_bytes` | `int` | `EventOFPPortStatsReply` | Total bytes transmitted through switch port: `port_stat.tx_bytes`. |
| `rx_bytes` | `int` | `EventOFPPortStatsReply` | Total bytes received through switch port: `port_stat.rx_bytes`. |
| `tx_kbps` | `int` | Derived + Cached | Transmit bandwidth: `int(((port.tx_bytes - prev_tx_bytes) * 8) / (delta_t * 1000))`. |
| `rx_kbps` | `float` | Derived + Cached | Receive bandwidth: `round(((port.rx_bytes - prev_rx_bytes) * 8) / (delta_t * 1000), 2)`. |
| `tot_kbps` | `float` | Derived | Total port throughput: `round(float(tx_kbps) + float(rx_kbps), 2)`. |

---

## 3. Operational Constraints & Assumptions

1. **Polling Frequency**:
   - Polling interval `POLL_INTERVAL_SEC` is set to **5.0 seconds** by default (matching the Kaggle dataset's sampling frequency).
   - Rate calculations track high-resolution timestamps (`time.time()`) to handle actual poll time variance ($\Delta t$).
2. **First-Poll Warmup**:
   - On the first poll ($t_0$), delta-based metrics (`pktrate`, `tx_kbps`, `rx_kbps`, `tot_kbps`) default to `0` as no baseline exists.
3. **Flow State Eviction**:
   - Flows removed by switch idle/hard timeouts or deleted via FlowMod are purged from the collector's internal delta cache after `TIMEOUT_CLEANUP_SEC = 30s` to prevent memory leaks.
4. **Thread Safety & Green Threads**:
   - Ryu operates on `eventlet` green threads. All file I/O operations and locks must remain strictly non-blocking. No synchronous blocking operations or native OS thread pools are permitted.

---

## 4. Storage & Artifact Generation

* **Live Flow CSV**: Saved directly to `data/real_mininet/<run_id>.csv` with standard header row.
* **Run Manifest (`data/real_mininet/manifest_<run_id>.json`)**:
  ```json
  {
    "run_id": "run_01_sanity",
    "timestamp": "2026-10-24T21:30:00Z",
    "poll_interval_sec": 5.0,
    "total_polls": 12,
    "total_rows": 120,
    "traffic_type": "benign_baseline",
    "switch_dpid": "0000000000000001",
    "features_logged": 18
  }
  ```
