import pandas as pd
import numpy as np
import os
import glob
import joblib
import time

def main():
    test_df = pd.read_csv('data/processed/test.csv')
    features = ['packet_count', 'byte_count', 'syn_ratio', 'asym_flow_ratio', 'src_ip_entropy']
    
    X_single = test_df[features].iloc[0:1]
    
    models = glob.glob('ml/models/results/*.pkl')
    
    print("Benchmarking single-record prediction latency (averaged over 1000 iterations)...")
    
    for m_path in models:
        m_name = os.path.basename(m_path).replace('.pkl', '')
        model = joblib.load(m_path)
        
        for _ in range(10):
            model.predict(X_single)
            
        start = time.perf_counter()
        for _ in range(1000):
            model.predict(X_single)
        end = time.perf_counter()
        
        avg_latency_ms = ((end - start) / 1000) * 1000
        print(f"{m_name:<20}: {avg_latency_ms:.4f} ms")

if __name__ == '__main__':
    main()
