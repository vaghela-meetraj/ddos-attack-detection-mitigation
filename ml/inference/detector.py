import joblib
import json
import pandas as pd
import os
import sys

# Ensure ml module is found
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))
from ml.preprocessing.feature_utils import compute_features

class DDoSDetector:
    def __init__(self, model_path='artifacts/kaggle/best_model.joblib', meta_path='artifacts/kaggle/best_model_meta.json'):
        # Tests and callers may still pass the legacy root-level artifact names.
        artifact_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', 'artifacts', 'kaggle'))
        if not os.path.exists(model_path) and os.path.basename(model_path) == 'best_model.joblib':
            model_path = os.path.join(artifact_dir, 'best_model.joblib')
        if not os.path.exists(meta_path) and os.path.basename(meta_path) == 'best_model_meta.json':
            meta_path = os.path.join(artifact_dir, 'best_model_meta.json')

        if not os.path.exists(model_path) or not os.path.exists(meta_path):
            raise FileNotFoundError(f"Model or metadata file not found at {model_path} / {meta_path}")
            
        self.model = joblib.load(model_path)
        with open(meta_path, 'r') as f:
            self.meta = json.load(f)
        self.features = self.meta['features']
        
    def detect(self, packet_records):
        """
        Processes a window of packet records and detects if it is a DDoS attack.
        packet_records: list of dictionaries with keys: src_ip, dst_ip, src_port, dst_port, proto, size, tcp_flags, timestamp
        Returns: True if attack detected, False if benign
        """
        # 1. Compute features
        feat_dict = compute_features(packet_records)
        
        # 2. Format as dataframe for sklearn
        df = pd.DataFrame([feat_dict])[self.features]
        
        # 3. Predict
        prediction = self.model.predict(df)[0]
        
        # Handle Isolation Forest label formatting (-1 is anomaly)
        if self.meta.get('model_name') == 'isolation_forest':
            return prediction == -1
            
        # Standard supervised models (1 is attack)
        return prediction == 1
