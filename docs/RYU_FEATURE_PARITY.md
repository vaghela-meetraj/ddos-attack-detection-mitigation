# Ryu Feature Parity Audit

This document assesses the operational feasibility of generating each Kaggle feature natively within a Ryu SDN controller at runtime, verified against empirical analysis of the Kaggle dataset (`data/raw/kaggle_ddos.csv`).

| Feature | Definition | Ryu Source | Assumed Polling Interval | Train/Serve Skew Risk |
|---------|------------|------------|--------------------------|-----------------------|
| `pktcount` | Total packets matched by a flow | `FlowStatsReply` | Configurable (e.g. 5s) | **Low**. Exact hardware counter. |
| `bytecount` | Total bytes matched by a flow | `FlowStatsReply` | Configurable (e.g. 5s) | **Low**. Exact hardware counter. |
| `dur` | Flow duration (seconds) | `FlowStatsReply` (`duration_sec`) | Configurable | **Low**. |
| `dur_nsec` | Flow duration (nanoseconds) | `FlowStatsReply` (`duration_nsec`) | Configurable | **Low**. |
| `tot_dur` | Total duration of the flow in nanoseconds (`dur * 1e9 + dur_nsec`) | Derived from `FlowStatsReply` | Configurable | **Low**. In the Kaggle dataset, `tot_dur` is individual flow duration in nanoseconds (formatted as scientific notation `%.2E`, e.g. `1.01E+11`), NOT the aggregated sum across all flows. |
| `flows` | Total active non-table-miss flows in switch | `FlowStatsReply` (len of list excluding priority-0) | Configurable | **Low**. Table-miss entries (priority 0) must be excluded. |
| `packetins` | Count of PacketIn events | Controller internal counter | N/A (Event-driven) | **High**. Windowed counter atomically reset at the start of each poll window. |
| `pktperflow`| `pktcount / flows` (average per switch) | Derived from `FlowStatsReply` | Configurable | **Medium**. Switch-wide packets divided by active flow count `n_flows`. |
| `byteperflow`| `bytecount / flows` (average per switch) | Derived from `FlowStatsReply` | Configurable | **Medium**. Switch-wide bytes divided by active flow count `n_flows`. |
| `pktrate` | Packets per second | Derived from `FlowStatsReply` | Configurable | **Medium**. Requires caching previous `pktcount` and dividing by delta time. Purged after 30s. |
| `Pairflow` | Presence of bidirectional flow (0 or 1) | Derived from `FlowStatsReply` | Configurable | **Medium**. Evaluated per-switch per-poll using 5-tuple `(ipv4_src, ipv4_dst, tp_src, tp_dst, ip_proto)`. In Kaggle data, 62.0% of benign flows and 57.1% of attack flows have `Pairflow = 1`. Non-IP flows explicitly evaluate to 0 to prevent signature collapse. |
| `Protocol` | Network protocol (TCP/UDP/ICMP)| `FlowStatsReply` (match fields) | Configurable | **Low**. Extracted from OpenFlow match `ip_proto` (6 -> TCP, 17 -> UDP, 1 -> ICMP). |
| `port_no` | Switch port number | `PortStatsReply` / Match | Configurable | **Low**. Physical ingress/egress port. |
| `tx_bytes` | Transmitted bytes on port | `PortStatsReply` | Configurable | **Low**. Exact hardware counter. |
| `rx_bytes` | Received bytes on port | `PortStatsReply` | Configurable | **Low**. Exact hardware counter. |
| `tx_kbps` | Transmit rate (kbps) | Derived from `PortStatsReply` | Configurable | **Medium**. Cached delta over delta_t. Skipped if port stats cache has no entry yet (port race). |
| `rx_kbps` | Receive rate (kbps) | Derived from `PortStatsReply` | Configurable | **Medium**. Cached delta over delta_t. In Kaggle, 506 rows have empty/NaN rates on startup. |
| `tot_kbps` | Total port bandwidth | Derived from `PortStatsReply` | Configurable | **Medium**. Sum of tx and rx rates. |

### Conclusion
With the Phase 1.5 collector implementation in `controller/ryu_apps/stats_collector.py`, feature definitions align with the Kaggle dataset:
- `tot_dur` is individual flow duration in nanoseconds (`dur * 1e9 + dur_nsec`), resolving previous documentation ambiguities.
- `Pairflow` evaluates 5-tuple reverse flow presence on the same switch within the same poll interval, setting 0 explicitly for non-IP traffic.
- Priority-0 table-miss entries are excluded from `flows` count and row generation.
- Port-stats race conditions skip kbps computation (writing empty fields) on cold cache, matching the Kaggle data distribution.
