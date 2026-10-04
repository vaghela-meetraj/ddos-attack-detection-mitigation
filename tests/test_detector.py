import pytest
from ml.inference.detector import DDoSDetector
import os

def test_detector_benign():
    detector = DDoSDetector(model_path='best_model.joblib', meta_path='best_model_meta.json')
    # Simulate a healthy, bidirectional traffic window
    records = []
    for i in range(10):
        records.append({'src_ip': '1.1.1.1', 'dst_ip': '2.2.2.2', 'src_port': 1234, 'dst_port': 80, 'proto': 'TCP', 'size': 100, 'tcp_flags': 0x10, 'timestamp': i})
        records.append({'src_ip': '2.2.2.2', 'dst_ip': '1.1.1.1', 'src_port': 80, 'dst_port': 1234, 'proto': 'TCP', 'size': 500, 'tcp_flags': 0x10, 'timestamp': i})
    
    is_attack = detector.detect(records)
    assert not is_attack, "Detector falsely flagged a benign, bidirectional flow as an attack."

def test_detector_attack():
    detector = DDoSDetector(model_path='best_model.joblib', meta_path='best_model_meta.json')
    # Simulate a heavy SYN flood with many different source IPs (high entropy, highly asymmetric)
    records = []
    for i in range(500):
        ip = f"{i%255}.0.0.1"
        records.append({'src_ip': ip, 'dst_ip': '2.2.2.2', 'src_port': 1234+i, 'dst_port': 80, 'proto': 'TCP', 'size': 64, 'tcp_flags': 0x02, 'timestamp': i})
        
    is_attack = detector.detect(records)
    assert is_attack, "Detector failed to identify a massive SYN flood as an attack."
