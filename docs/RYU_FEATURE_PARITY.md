# Ryu Feature Parity Audit

This document assesses the operational feasibility of generating each Kaggle feature natively within a Ryu SDN controller at runtime.

| Feature | Definition | Ryu Source | Assumed Polling Interval | Train/Serve Skew Risk |
|---------|------------|------------|--------------------------|-----------------------|
| `pktcount` | Total packets matched by a flow | `FlowStatsReply` | Configurable (e.g. 5s) | **Low**. Exact hardware counter. |
| `bytecount` | Total bytes matched by a flow | `FlowStatsReply` | Configurable (e.g. 5s) | **Low**. Exact hardware counter. |
| `dur` | Flow duration (seconds) | `FlowStatsReply` (`duration_sec`) | Configurable | **Low**. |
| `dur_nsec` | Flow duration (nanoseconds) | `FlowStatsReply` (`duration_nsec`) | Configurable | **Low**. |
| `tot_dur` | Total duration of all flows | Aggregated `FlowStatsReply` | Configurable | **Medium**. Requires controller memory to track global state. |
| `flows` | Total active flows in switch | `FlowStatsReply` (len of list) | Configurable | **Low**. |
| `packetins` | Count of PacketIn events | Controller internal counter | N/A (Event-driven) | **High**. Train data captures this over unknown fixed intervals. Controller must recreate this exact time bucket. |
| `pktperflow`| `pktcount / flows` (ambiguous) | Derived from `FlowStatsReply` | Configurable | **High**. Definition is ambiguous. Does it mean packets per specific flow, or average packets per active flow on the switch? |
| `byteperflow`| `bytecount / flows` (ambiguous)| Derived from `FlowStatsReply` | Configurable | **High**. Similar ambiguity to `pktperflow`. |
| `pktrate` | Packets per second | Derived from `FlowStatsReply` | Configurable | **Medium**. Requires caching previous `pktcount` and dividing by delta time. |
| `Pairflow` | Presence of bidirectional flow | Derived from `FlowStatsReply` | Configurable | **High**. Definition ambiguous. Is it a boolean per flow, or a count? |
| `Protocol` | Network protocol (TCP/UDP/ICMP)| `FlowStatsReply` (match fields) | Configurable | **Low**. Extracted from OpenFlow match `ip_proto`. |
| `port_no` | Switch port number | `PortStatsReply` | Configurable | **Low**. Exact hardware counter. |
| `tx_bytes` | Transmitted bytes on port | `PortStatsReply` | Configurable | **Low**. Exact hardware counter. |
| `rx_bytes` | Received bytes on port | `PortStatsReply` | Configurable | **Low**. Exact hardware counter. |
| `tx_kbps` | Transmit rate (kbps) | Derived from `PortStatsReply` | Configurable | **Medium**. Requires caching previous `tx_bytes` and computing rate. |
| `rx_kbps` | Receive rate (kbps) | Derived from `PortStatsReply` | Configurable | **Medium**. Requires caching previous `rx_bytes` and computing rate. |
| `tot_kbps` | Total port bandwidth | Derived from `PortStatsReply` | Configurable | **Medium**. Sum of tx and rx rates. |

### Conclusion
While all features are theoretically derivable from OpenFlow polling, features like `packetins`, `pktperflow`, and `Pairflow` have high risks of train/serve skew because their exact accumulation window sizes or mathematical definitions in the Kaggle dataset are undocumented. 

**Note: The feature definitions above are inferred from the Kaggle schema and must be verified against live Ryu output in Phase 1.5.**
