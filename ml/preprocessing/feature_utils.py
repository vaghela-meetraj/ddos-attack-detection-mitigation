import math
from collections import Counter
from typing import List, Dict, Any

def compute_features(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Compute features from a list of packet records for one window.
    Each record must have: src_ip, dst_ip, src_port, dst_port, proto, size, tcp_flags, timestamp
    """
    packet_count = len(records)
    if packet_count == 0:
        return {
            "packet_count": 0,
            "byte_count": 0,
            "syn_ratio": 0.0,
            "asym_flow_ratio": 0.0,
            "src_ip_entropy": 0.0
        }

    byte_count = sum(r.get('size', 0) for r in records)

    # SYN ratio (pure SYN packets for SYN flood detection: tcp_flags == 0x02)
    syn_count = sum(1 for r in records if r.get('tcp_flags', 0) == 0x02 and r.get('proto') == 'TCP')
    syn_ratio = syn_count / packet_count

    # Asymmetric flow ratio: ratio of unidirectional flows to total flows
    flows = Counter()
    for r in records:
        src, dst = r.get('src_ip'), r.get('dst_ip')
        flows[(src, dst)] += 1

    total_flows = len(flows)
    asym_flows = 0
    for (src, dst) in flows:
        if (dst, src) not in flows:
            asym_flows += 1
    
    asym_flow_ratio = asym_flows / total_flows if total_flows > 0 else 0.0

    # Source IP entropy
    src_ips = [r.get('src_ip') for r in records]
    ip_counts = Counter(src_ips)
    entropy = 0.0
    for count in ip_counts.values():
        p = count / packet_count
        entropy -= p * math.log2(p)

    return {
        "packet_count": packet_count,
        "byte_count": byte_count,
        "syn_ratio": syn_ratio,
        "asym_flow_ratio": asym_flow_ratio,
        "src_ip_entropy": entropy
    }
