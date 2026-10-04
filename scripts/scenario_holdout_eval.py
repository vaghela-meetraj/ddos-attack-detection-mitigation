import pandas as pd
import numpy as np
import os
import glob
import joblib
from sklearn.metrics import accuracy_score, f1_score

def main():
    unseen_df = pd.read_csv('data/processed/test_unseen.csv')
    features = ['packet_count', 'byte_count', 'syn_ratio', 'asym_flow_ratio', 'src_ip_entropy']
    X_unseen = unseen_df[features]
    y_unseen = unseen_df['label']
    
    models = glob.glob('ml/models/results/*.pkl')
    print(f"Evaluating {len(models)} models on unseen scenario data ({len(X_unseen)} records).")
    
    results = []
    for m_path in models:
        m_name = os.path.basename(m_path).replace('.pkl', '')
        model = joblib.load(m_path)
        
        if m_name == 'isolation_forest':
            preds = model.predict(X_unseen)
            preds = np.where(preds == 1, 0, 1)
        else:
            preds = model.predict(X_unseen)
            
        acc = accuracy_score(y_unseen, preds)
        f1 = f1_score(y_unseen, preds, zero_division=0)
        results.append((m_name, acc, f1))
        
    results.sort(key=lambda x: x[2], reverse=True)
    print("\n--- Unseen Scenario Evaluation ---")
    for r in results:
        print(f"{r[0]:<20}: Acc={r[1]:.4f}, F1={r[2]:.4f}")

if __name__ == '__main__':
    main()
