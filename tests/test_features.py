import pytest
import math
from ml.preprocessing.feature_utils import compute_features

def test_compute_features_empty():
    features = compute_features([])
    assert features['packet_count'] == 0
    assert features['byte_count'] == 0
    assert features['syn_ratio'] == 0.0
    assert features['asym_flow_ratio'] == 0.0
    assert features['src_ip_entropy'] == 0.0

def test_compute_features_hand_computed():
    records = [
        # Flow 1 (forward)
        {'src_ip': '192.168.1.1', 'dst_ip': '10.0.0.1', 'src_port': 1234, 'dst_port': 80, 'proto': 'TCP', 'size': 100, 'tcp_flags': 0x02, 'timestamp': 1},
        # Flow 1 (reverse)
        {'src_ip': '10.0.0.1', 'dst_ip': '192.168.1.1', 'src_port': 80, 'dst_port': 1234, 'proto': 'TCP', 'size': 200, 'tcp_flags': 0x12, 'timestamp': 2},
        # Flow 2 (asymmetric - no reverse)
        {'src_ip': '192.168.1.2', 'dst_ip': '10.0.0.1', 'src_port': 4321, 'dst_port': 80, 'proto': 'TCP', 'size': 100, 'tcp_flags': 0x02, 'timestamp': 3},
        # Flow 3 (asymmetric - no reverse)
        {'src_ip': '192.168.1.3', 'dst_ip': '10.0.0.1', 'src_port': 5555, 'dst_port': 80, 'proto': 'TCP', 'size': 100, 'tcp_flags': 0x02, 'timestamp': 4}
    ]

    features = compute_features(records)

    assert features['packet_count'] == 4
    assert features['byte_count'] == 500

    # SYN ratio: 3 SYN packets (records 0, 2, 3 have tcp_flags 0x02) out of 4 total packets
    assert features['syn_ratio'] == 3 / 4

    # Asymmetric flow ratio:
    # unique flows (src, dst):
    # (192.168.1.1, 10.0.0.1) -> has reverse
    # (10.0.0.1, 192.168.1.1) -> has reverse
    # (192.168.1.2, 10.0.0.1) -> NO reverse
    # (192.168.1.3, 10.0.0.1) -> NO reverse
    # Total unique flows: 4. Asymmetric flows: 2.
    assert features['asym_flow_ratio'] == 2 / 4

    # Source IP entropy:
    # 192.168.1.1: 1/4
    # 10.0.0.1: 1/4
    # 192.168.1.2: 1/4
    # 192.168.1.3: 1/4
    # Entropy = -4 * (0.25 * log2(0.25)) = -4 * (0.25 * -2) = 2.0
    assert math.isclose(features['src_ip_entropy'], 2.0)
