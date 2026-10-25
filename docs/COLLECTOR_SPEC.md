# OpenFlow Switch Statistics Collector Specification

## 1. Overview & Architecture

The collector module (`controller/ryu_apps/stats_collector.py`) runs as a Ryu OpenFlow 1.3 application (`app_manager.RyuApp`). Its primary responsibility is periodically polling OpenFlow switches, collecting flow and port statistics, deriving 18 Kaggle-compatible network features in real time, and recording them to structured CSV files for offline and online validation.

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
| `tot_dur` | `float` | `EventOFPFlowStatsReply` | Total flow duration in nanoseconds: `float(flow.duration_sec * 1e9 + flow.duration_nsec)`. (Verified against Kaggle CSV scale). |
| `flows` | `int` | `EventOFPFlowStatsReply` | Total active non-table-miss flows installed on the switch: `len(non_miss_flows)`. Priority-0 table-miss is excluded. |
| `packetins` | `int` | `EventOFPPacketIn` | Number of `PacketIn` events intercepted by the controller during the last polling window. Counter is atomically reset at the start of each poll window. |
| `pktperflow` | `int` | Derived | Average packets per active flow: `int(flow.packet_count / max(1, n_flows))`. |
| `byteperflow` | `int` | Derived | Average bytes per active flow: `int(flow.byte_count / max(1, n_flows))`. |
| `pktrate` | `int` | Derived + Cached | Packet transmission rate: `int((flow.packet_count - prev_packet_count) / max(0.001, delta_t))`. Looked up from controller flow cache. |
| `Pairflow` | `int` | Derived | Bidirectional flow indicator (`1` or `0`). Evaluated via 5-tuple `(ipv4_src, ipv4_dst, tp_src, tp_dst, ip_proto)`. Set to `1` if a complementary reverse flow exists on the same switch in the same poll. Non-IP flows explicitly evaluate to `0`. |
| `Protocol` | `string` | OpenFlow Match | Network protocol string: `"TCP"` (IP proto 6), `"UDP"` (IP proto 17), `"ICMP"` (IP proto 1), or `"OTHER"`. |
| `port_no` | `int` | OpenFlow Match / Port | Switch physical ingress/egress port number associated with the flow: `flow.match['in_port']`. |
| `tx_bytes` | `int` | `EventOFPPortStatsReply` | Total bytes transmitted through switch port: `port_stat.tx_bytes`. |
| `rx_bytes` | `int` | `EventOFPPortStatsReply` | Total bytes received through switch port: `port_stat.rx_bytes`. |
| `tx_kbps` | `int` | Derived + Cached | Transmit bandwidth: `int(((port.tx_bytes - prev_tx_bytes) * 8) / (delta_t * 1000))`. Skipped if port stats cache has no entry yet (port race). |
| `rx_kbps` | `float` | Derived + Cached | Receive bandwidth: `round(((port.rx_bytes - prev_rx_bytes) * 8) / (delta_t * 1000), 2)`. Skipped if port stats cache has no entry yet. |
| `tot_kbps` | `float` | Derived | Total port throughput: `round(float(tx_kbps) + float(rx_kbps), 2)`. Skipped if port stats cache has no entry yet. |

---

## 3. Operational Constraints & Assumptions

1. **Polling Frequency & Timeouts**:
   - Polling interval `POLL_INTERVAL_SEC` is set to **5.0 seconds** by default.
   - Flow `idle_timeout` is computed as `max(20, int(3 * POLL_SEC))` so flows survive across consecutive polling intervals.
2. **Learning Switch Flow Installation**:
   - Installs IPv4 flows with `eth_type=0x0800`, `ipv4_src`, `ipv4_dst`, `ip_proto`, and TCP/UDP ports when `MATCH_PORTS` is `True` (default `True`).
   - Non-IP packets use L2 matches (`eth_src`, `eth_dst`).
   - Flows are never installed for `OFPP_FLOOD`.
   - Flow table saturation protection: if active flows exceed `MAX_FLOWS_PER_SWITCH` (default `2000`), flow installation falls back to IP-only matches (omitting L4 ports).
3. **Multipart Buffer**:
   - `FlowStatsReply` messages are buffered per datapath until `OFPMPF_REPLY_MORE` clears.
4. **Flow State Eviction**:
   - Inactive flow cache entries in `prev_flow_stats` are purged after `DEFAULT_TIMEOUT_CLEANUP_SEC = 30.0` seconds to prevent memory leaks.
5. **Port-Stats Race Condition**:
   - Because `OFPFlowStatsReply` and `OFPPortStatsReply` arrive asynchronously, if the port cache has no entry yet for a given switch, the collector skips the row's kbps computation for that poll instead of writing zeros.
6. **Run ID Handshake**:
   - The current experiment `run_id` is read each poll from `/tmp/sdn_run_id.txt` (defaulting to `"none"` if missing). Rows are not written to CSV while `run_id` is `"none"`.

7. **Metadata Columns & Ground-Truth Labelling**:
   - Every CSV row includes 6 metadata columns following the 18 Kaggle features: `timestamp`, `datapath_id`, `run_id`, `label`, `src_ip`, `dst_ip`.
   - `src_ip` and `dst_ip` capture the flow's IPv4 match addresses (`ipv4_src`, `ipv4_dst`), defaulting to an empty string `""` for non-IP traffic. They are strictly metadata columns and are **never model input**.
   - The `label` column in the collector CSV is always `0` at runtime and is **ignored**; accurate ground-truth labelling is performed offline by correlating flow timestamps and `src_ip` with the orchestrator's ground-truth attack manifest (`manifest_<run_id>.json`). This prevents benign flows inside attack time windows from being mislabelled as attacks.

---

## 4. Storage & Artifact Generation

* **Live Flow CSV**: Saved directly to `data/real_mininet/<run_id>.csv` with standard header row (`ALL_COLUMNS = KAGGLE_FEATURE_COLUMNS + METADATA_COLUMNS`).
* **Collector Metadata Manifest (`data/real_mininet/collector_meta_<run_id>.json`)**:
  To avoid name collision with the orchestrator's ground-truth file (`manifest_<run_id>.json`), the collector persists runtime telemetry as `collector_meta_<run_id>.json`:
  ```json
  {
    "run_id": "run_01_sanity",
    "timestamp": 1729805400.123,
    "poll_interval_sec": 5.0,
    "total_polls": 12,
    "total_rows": 120,
    "total_rows_written": 120,
    "traffic_type": "benign_baseline",
    "switch_dpid": "0000000000000001",
    "features_logged": 18,
    "csv_path": "data/real_mininet/run_01_sanity.csv",
    "feature_columns": ["pktcount", "bytecount", "..."],
    "schema_compliant": true
  }
  ```
* **Orchestrator Ground-Truth Manifest (`data/real_mininet/manifest_<run_id>.json`)**:
  Reserved exclusively for the traffic orchestrator to record scenario attack start/stop timestamps, adversary source IPs, and victim targets for offline evaluation.
