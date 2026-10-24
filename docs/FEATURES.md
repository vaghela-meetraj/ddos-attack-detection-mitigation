# Window-based features (computed per switch every WINDOW_SEC=2s)
| name | description |
|---|---|
| pkt_rate | packets/sec in window |
| byte_rate | bytes/sec |
| avg_pkt_size | bytes/packet |
| flow_count | active flows |
| new_flow_rate | new flows/sec |
| unique_src_ips | distinct source IPs |
| unique_dst_ips | distinct destination IPs |
| src_ip_entropy | Shannon entropy of src IPs |
| dst_ip_entropy | Shannon entropy of dst IPs |
| src_port_entropy | entropy of source ports |
| dst_port_entropy | entropy of dest ports |
| tcp_ratio, udp_ratio, icmp_ratio | protocol share of packets |
| syn_ratio | SYN packets / TCP packets |
| asym_flow_ratio | flows with no reverse flow / total flows |
| small_pkt_ratio | share of packets < 100 bytes |
| flow_dur_mean, flow_dur_std | flow durations |
| pkts_per_flow_mean | mean packets per flow |
Label: 0 = benign, 1 = attack. Extra columns (not features): attack_type, scenario_id, run_id, timestamp.
Rule: a function `compute_features(packets_or_flowstats) -> dict` lives in ml/preprocessing/feature_utils.py
and is reused by Ryu later, so training and runtime features are identical.