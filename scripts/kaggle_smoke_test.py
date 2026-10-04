import joblib
import json
import pandas as pd
import numpy as np

def main():
    print("--- Kaggle Model Smoke Test ---")
    model = joblib.load("artifacts/kaggle/best_model.joblib")
    with open("artifacts/kaggle/best_model_meta.json", "r") as f:
        meta = json.load(f)
        
    features = meta["features"]
    threshold = meta["threshold"]
    
    # Load 1 row of test data
    test_df = pd.read_csv("data/processed/kaggle/test.csv").iloc[[0]]
    X = test_df[features]
    y = test_df["label"].iloc[0]
    
    if hasattr(model, "predict_proba"):
        prob = model.predict_proba(X)[0][1]
        pred = 1 if prob >= threshold else 0
    else:
        prob = model.decision_function(X)[0]
        pred = 1 if prob >= threshold else 0
        
    print(f"Test Row True Label: {y}")
    print(f"Model Probability: {prob:.4f}")
    print(f"Applied Threshold: {threshold}")
    print(f"Final Prediction: {pred}")
    
    if pred == y:
        print("Smoke Test: PASS")
    else:
        print("Smoke Test: WARNING (Predicted wrong, but it's just 1 row)")

if __name__ == "__main__":
    main()
