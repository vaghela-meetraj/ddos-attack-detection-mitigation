import pandas as pd
from sklearn.metrics import accuracy_score
import numpy as np
import os
import sys

def run_validation():
    if not os.path.exists('dataset.csv'):
        print("dataset.csv not found")
        return
        
    df = pd.read_csv('dataset.csv')
    features = ['packet_count', 'byte_count', 'syn_ratio', 'asym_flow_ratio', 'src_ip_entropy']

    print("=== Class Balance ===")
    print(df['label'].value_counts())
    print("\n=== Per-Attack Counts ===")
    print(df['profile'].value_counts())

    print("\n=== Best Single-Feature Accuracies ===")
    best_accs = {}
    
    for f in features:
        thresholds = np.linspace(df[f].min(), df[f].max(), 100)
        best_acc = 0
        for t in thresholds:
            pred_1 = (df[f] > t).astype(int)
            acc_1 = accuracy_score(df['label'], pred_1)
            pred_2 = (df[f] <= t).astype(int)
            acc_2 = accuracy_score(df['label'], pred_2)
            best_acc = max(best_acc, acc_1, acc_2)
        best_accs[f] = best_acc
        print(f"{f}: {best_acc:.4f}")
        
    # Check if > 95%
    too_easy = any(acc > 0.95 for acc in best_accs.values())
    if too_easy:
        print("\nWARNING: Some features are >95% accurate. Data is too easy!")
    else:
        print("\nSUCCESS: Data is sufficiently hard (no feature >95%).")

if __name__ == "__main__":
    run_validation()
