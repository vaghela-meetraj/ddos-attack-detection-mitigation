import joblib
import json
import shutil
import os
import pandas as pd

def main():
    print("Exporting Best Model (LightGBM)...")
    
    # 1. Copy model
    src = "artifacts/kaggle/lightgbm.pkl"
    dst = "artifacts/kaggle/best_model.joblib"
    shutil.copy2(src, dst)
    
    # 2. Generate Meta
    with open('configs/feature_schema_kaggle.json', 'r') as f:
        schema = json.load(f)
        features = [col['name'] for col in schema['features']]
        
    meta = {
        "version": "1.0-kaggle",
        "model_type": "LightGBM",
        "threshold": 0.861,
        "polling_interval_sec": 5,
        "features": features,
        "metrics": {
            "fpr": 0.008,
            "recall": 0.829,
            "precision": 0.970,
            "f1": 0.894,
            "latency_ms": 1.28
        }
    }
    
    with open("artifacts/kaggle/best_model_meta.json", "w") as f:
        json.dump(meta, f, indent=4)
        
    print("Export complete.")

if __name__ == "__main__":
    main()
