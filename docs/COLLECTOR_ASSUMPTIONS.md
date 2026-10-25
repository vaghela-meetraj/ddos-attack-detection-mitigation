# Collector Assumptions — Exact Definitions of All 18 Kaggle Features

**Source of truth**: `controller/ryu_apps/stats_collector.py` (`StatsFeatureEngine.extract_features_from_flows`).  
**Schema authority**: `configs/feature_schema_kaggle.json` (column order is binding).  
**Last updated**: Phase 1.5 (Audit Resolution).

---

## 1. Feature Derivation Table

All 18 features are derived per non-table-miss flow entry from a complete
(de-fragmented) `OFPFlowStatsReply` body. Port-based features are looked up
from the most recent `OFPPortStatsReply` for the flow's ingress port.

| # | Feature | Type | Source | Exact Formula / Definition |
|:--|:--------|:----:|:-------|:---------------------------|
| 1 | `pktcount` | `int` | `FlowStatsReply` | `int(flow.packet_count)` — cumulative packets matched by this flow entry since installation. |
| 2 | `bytecount` | `int` | `FlowStatsReply` | `int(flow.byte_count)` — cumulative bytes matched by this flow entry since installation. |
| 3 | `dur` | `int` | `FlowStatsReply` | `int(flow.duration_sec)` — whole seconds this flow entry has been active. |
| 4 | `dur_nsec` | `int` | `FlowStatsReply` | `int(flow.duration_nsec)` — nanosecond remainder of the flow duration. |
| 5 | `tot_dur` | `float` | Derived | `float(dur * 1e9 + dur_nsec)` — total flow duration in nanoseconds. Formatted in Kaggle as scientific notation (e.g. `1.01E+11`). |
| 6 | `flows` | `int` | `FlowStatsReply` | `len(non_table_miss_flows)` — count of active flow entries on the switch **excluding** the table-miss (priority-0) entry. |
| 7 | `packetins` | `int` | PacketIn event counter | Windowed count of `OFPPacketIn` events received since the previous poll. Counter is atomically reset at the start of each poll. Zero on the first poll. |
| 8 | `pktperflow` | `int` | Derived | `int(flow.packet_count / max(1, flows))` — this flow's cumulative packet count divided by the total number of active non-table-miss flows on the switch. |
| 9 | `byteperflow` | `int` | Derived | `int(flow.byte_count / max(1, flows))` — same denominator as `pktperflow` but for bytes. |
| 10 | `pktrate` | `int` | Derived + cache | `int((packet_count − prev_packet_count) / max(0.001, Δt))` — instantaneous packet rate in packets/second. `Δt` is the real elapsed time since the previous poll. **Zero on the first poll** (no baseline). Purged after 30s of inactivity. |
| 11 | `Pairflow` | `int` | Derived | `1` if a complementary reverse flow exists in the **same** FlowStatsReply (same switch, same poll), else `0`. Evaluated using 5-tuple: `(ipv4_src, ipv4_dst, tp_src, tp_dst, ip_proto)`. Non-IP flows (e.g. ARP) explicitly evaluate to `0` to prevent collapsed signatures. |
| 12 | `Protocol` | `string` | OF match `ip_proto` | `"TCP"` (ip_proto=6), `"UDP"` (ip_proto=17), `"ICMP"` (ip_proto=1), `"OTHER"` otherwise. Derived from the flow's match field, not from packet inspection. |
| 13 | `port_no` | `int` | OF match | `int(match["in_port"])` — the OpenFlow ingress port number associated with this flow. |
| 14 | `tx_bytes` | `int` | `PortStatsReply` | Cumulative bytes transmitted through the ingress port since the switch started. Looked up from the port stats cache by `(dpid, in_port)`. |
| 15 | `rx_bytes` | `int` | `PortStatsReply` | Cumulative bytes received through the ingress port since the switch started. |
| 16 | `tx_kbps` | `int` | Derived + cache | `int((Δtx_bytes × 8) / (Δt × 1000))` — transmit bandwidth in kilobits/second. If port stats cache has no entry yet (port race), computation is skipped (written as `""`). |
| 17 | `rx_kbps` | `float` | Derived + cache | `round((Δrx_bytes × 8) / (Δt × 1000), 2)` — receive bandwidth in kilobits/second. Skipped if port stats cache has no entry yet. |
| 18 | `tot_kbps` | `float` | Derived | `round(tx_kbps + rx_kbps, 2)` — total bidirectional port throughput in kilobits/second. Skipped if port stats cache has no entry yet. |

---

## 2. Metadata Columns (not features — excluded from model input)

| Column | Type | Value |
|:-------|:----:|:------|
| `timestamp` | `float` | `time.time()` epoch seconds at the moment features are computed. **Always a float, never an ISO string.** |
| `datapath_id` | `str` | `str(dpid)` — the OpenFlow datapath identifier. |
| `run_id` | `str` | Contents of `/tmp/sdn_run_id.txt` read fresh each poll. Rows are **not written** to CSV while `run_id` is `"none"`. |
| `label` | `int` | Always `0` at runtime and **ignored** in evaluation. Ground-truth labels are applied offline via the orchestrator's ground-truth manifest (`manifest_<run_id>.json`). |
| `src_ip` | `str` | Source IPv4 address from OpenFlow match `ipv4_src` (empty string `""` if absent). Metadata only. |
| `dst_ip` | `str` | Destination IPv4 address from OpenFlow match `ipv4_dst` (empty string `""` if absent). Metadata only. |

---

## 3. Operational Assumptions

### 3.1 Table-Miss Exclusion
The controller installs a catch-all `priority=0` flow entry (table-miss) at switch connection time.  
This entry has **no IPv4 match fields**, wildcard everything, and causes all Pairflow and Protocol lookups to degrade to meaningless defaults.  
Both the Ryu handler and `extract_features_from_flows` filter it out:
```python
flows = [s for s in all_stats if getattr(s, "priority", 1) > 0]
```
The `flows` feature therefore counts only meaningful, installed flow entries, and priority-0 entries are never written to CSV rows.

### 3.2 Multipart FlowStats Replies
OpenFlow 1.3 may split a `FlowStatsReply` across multiple messages, each with `OFPMPF_REPLY_MORE` set in the flags field until the last segment.  
The handler accumulates all segments in a per-datapath buffer (`self._flow_buf`) and only invokes feature extraction once the final segment arrives (`OFPMPF_REPLY_MORE` clear).  
This ensures:
- `Pairflow` sees the complete set of flows for a switch in one poll.
- `flows` count is accurate.
- Rates (`pktrate`, `tx_kbps`, `rx_kbps`) are computed from a single consistent snapshot.

### 3.3 Learning Switch Flow Installation
Learned flows are installed with:
- **IPv4 traffic**: `OFPMatch(in_port, eth_type=0x0800, ipv4_src, ipv4_dst, ip_proto, tcp_src/tcp_dst or udp_src/udp_dst)` when `MATCH_PORTS` is True (default True).
- **Table saturation fallback**: When active flows exceed `MAX_FLOWS_PER_SWITCH` (default 2000), flow installation falls back to IP-only matches (omitting L4 ports).
- **Non-IP traffic**: `OFPMatch(in_port, eth_src, eth_dst)` (L2 match).
- Flows for `OFPP_FLOOD` are **never installed**.
- `idle_timeout = max(20, int(3 * POLL_SEC))` — ensures flows survive at least three polling intervals.
- `hard_timeout = 0` — no hard timeout; `idle_timeout` evicts inactive entries.

### 3.4 run_id Freshness & Guard
`read_run_id()` is called **once per poll** from `/tmp/sdn_run_id.txt` (not at startup).  
The orchestrator writes the current `run_id` to this file when beginning a scenario and writes `"none"` upon completion.  
Rows are **never written** to CSV when `run_id` is `"none"`.

### 3.5 Port-Stats Race Handling
Because `OFPFlowStatsReply` and `OFPPortStatsReply` are asynchronous, the port stats cache may be unpopulated on the very first poll.  
Rather than writing synthetic zeros for bandwidth, the collector skips the row's kbps computation for that poll (leaving `tx_kbps`, `rx_kbps`, `tot_kbps` empty), matching the 506 startup rows observed in the Kaggle training dataset.

### 3.6 Cache Eviction
Entries in `prev_flow_stats` not updated for `DEFAULT_TIMEOUT_CLEANUP_SEC = 30.0` seconds are evicted to prevent unbounded memory growth.

---

## 4. Summary of Audit Fixes

| Issue | Old behaviour | Fixed behaviour |
|:------|:-------------|:----------------|
| Learning switch match | `OFPMatch(in_port, eth_dst)` — L2 only | IPv4: `OFPMatch(in_port, eth_type=0x0800, ipv4_src, ipv4_dst, ip_proto, ports)` |
| Pairflow always 0 | L2-only flows → empty `ipv4_src` → guard fails | 5-tuple matching; non-IP flows explicitly get `0` (no signature collapse) |
| Multipart replies | Processed one segment at a time | Buffered per datapath until `OFPMPF_REPLY_MORE` clears |
| run_id coupling | Read once at startup from env var | Read fresh each poll from `/tmp/sdn_run_id.txt`; skip write if `"none"` |
| Manifest timestamp | ISO-8601 string (`time.strftime`) | `float` (`time.time()`) — epoch seconds |
| Manifest name collision | Wrote `manifest_<run_id>.json` | Renamed collector file to `collector_meta_<run_id>.json`; `manifest_<run_id>.json` reserved for orchestrator ground truth |
| Flow IP metadata | No IP columns in CSV | Added `src_ip` and `dst_ip` to metadata columns for precise offline labelling |
| CSV `label` column | Expected from env var | Always 0 at collection; ignored in favor of orchestrator's ground-truth manifest |
| Port stats race | Wrote zeros | Skips kbps computation on cold port cache |
| Cache eviction | Unbounded growth | Inactive entries purged after 30s |
