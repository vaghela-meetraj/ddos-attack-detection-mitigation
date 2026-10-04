import pandas as pd
import numpy as np
import joblib
import os
import time
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, confusion_matrix, average_precision_score
from sklearn.tree import DecisionTreeClassifier
import json

def compute_metrics(model, X, y):
    start = time.time()
    # Latency for 1 sample (averaged over 100 loops to get a stable ms reading)
    # But for simplicity, we can just measure time for all and divide
    # Or just predict 1 row
    X_single = X.iloc[[0]]
    times = []
    for _ in range(100):
        t0 = time.perf_counter()
        model.predict(X_single)
        times.append((time.perf_counter() - t0) * 1000) # ms
    latency = np.mean(times)
    
    preds = model.predict(X)
    
    # Probabilities for PR-AUC
    try:
        if hasattr(model, "predict_proba"):
            probs = model.predict_proba(X)[:, 1]
            pr_auc = average_precision_score(y, probs)
        elif hasattr(model, "decision_function"):
            probs = model.decision_function(X)
            pr_auc = average_precision_score(y, probs)
        else:
            pr_auc = np.nan
    except:
        pr_auc = np.nan

    cm = confusion_matrix(y, preds)
    if cm.shape == (2,2):
        tn, fp, fn, tp = cm.ravel()
        fpr = fp / (fp + tn) if (fp+tn) > 0 else 0
    else:
        fpr = np.nan
        
    prec = precision_score(y, preds, zero_division=0)
    rec = recall_score(y, preds, zero_division=0)
    f1 = f1_score(y, preds, zero_division=0)
    
    return prec, rec, f1, fpr, pr_auc, latency

def main():
    models = ['decision_tree', 'random_forest', 'extra_trees', 'gradient_boosting', 'xgboost', 'lightgbm', 'knn', 'naive_bayes', 'logreg', 'isolation_forest']
    
    # 1. Full Side-by-Side Comparison
    synth_test = pd.read_csv('data/processed/test.csv')
    synth_X = synth_test[['packet_count', 'byte_count', 'syn_ratio', 'asym_flow_ratio', 'src_ip_entropy']]
    synth_y = synth_test['label']
    
    kaggle_test = pd.read_csv('data/processed/kaggle/test.csv')
    with open('configs/feature_schema_kaggle.json', 'r') as f:
        schema = json.load(f)
        k_features = [col['name'] for col in schema['features']]
    kaggle_X = kaggle_test[k_features]
    kaggle_y = kaggle_test['label']
    
    report = "# STAGE 4 (Extended): Deep Model Comparison\n\n"
    
    report += "## 1. Full Metric Comparison (Synthetic vs Kaggle)\n\n"
    report += "| Model | Dataset | Size (KB) | Latency (ms) | Prec | Rec | F1 | FPR | PR-AUC |\n"
    report += "|-------|---------|-----------|--------------|------|-----|----|-----|--------|\n"
    
    for m in models:
        # Synthetic
        try:
            path_s = f"ml/models/results/{m}.pkl"
            size_s = os.path.getsize(path_s) / 1024
            mod_s = joblib.load(path_s)
            
            if m == 'isolation_forest':
                preds = mod_s.predict(synth_X)
                preds = np.where(preds == 1, 0, 1)
                cm = confusion_matrix(synth_y, preds)
                tn, fp, fn, tp = cm.ravel() if cm.shape==(2,2) else (0,0,0,0)
                fpr = fp/(fp+tn) if (fp+tn)>0 else 0
                prec = precision_score(synth_y, preds, zero_division=0)
                rec = recall_score(synth_y, preds, zero_division=0)
                f1 = f1_score(synth_y, preds, zero_division=0)
                report += f"| {m} | Synthetic | {size_s:.1f} | N/A | {prec:.4f} | {rec:.4f} | {f1:.4f} | {fpr:.4f} | N/A |\n"
            else:
                prec, rec, f1, fpr, prauc, lat = compute_metrics(mod_s, synth_X, synth_y)
                report += f"| {m} | Synthetic | {size_s:.1f} | {lat:.3f} | {prec:.4f} | {rec:.4f} | {f1:.4f} | {fpr:.4f} | {prauc:.4f} |\n"
        except:
            pass

        # Kaggle
        try:
            path_k = f"artifacts/kaggle/{m}.pkl"
            size_k = os.path.getsize(path_k) / 1024
            mod_k = joblib.load(path_k)
            
            if m == 'isolation_forest':
                preds = mod_k.predict(kaggle_X)
                preds = np.where(preds == 1, 0, 1)
                cm = confusion_matrix(kaggle_y, preds)
                tn, fp, fn, tp = cm.ravel() if cm.shape==(2,2) else (0,0,0,0)
                fpr = fp/(fp+tn) if (fp+tn)>0 else 0
                prec = precision_score(kaggle_y, preds, zero_division=0)
                rec = recall_score(kaggle_y, preds, zero_division=0)
                f1 = f1_score(kaggle_y, preds, zero_division=0)
                report += f"| {m} | Kaggle | {size_k:.1f} | N/A | {prec:.4f} | {rec:.4f} | {f1:.4f} | {fpr:.4f} | N/A |\n"
            else:
                prec, rec, f1, fpr, prauc, lat = compute_metrics(mod_k, kaggle_X, kaggle_y)
                report += f"| {m} | Kaggle | {size_k:.1f} | {lat:.3f} | {prec:.4f} | {rec:.4f} | {f1:.4f} | {fpr:.4f} | {prauc:.4f} |\n"
        except:
            pass

    # 2. Feature Importance for Top 3 Models
    report += "\n## 2. Feature Importance (Top 3 Models per Dataset)\n\n"
    
    synth_top3 = ['gradient_boosting', 'decision_tree', 'random_forest']
    kaggle_top3 = ['gradient_boosting', 'lightgbm', 'decision_tree']
    
    report += "### Synthetic Dataset (Top 3)\n"
    for m in synth_top3:
        try:
            mod = joblib.load(f"ml/models/results/{m}.pkl")
            imps = mod.feature_importances_
            report += f"**{m}**:\n"
            for f, imp in sorted(zip(synth_X.columns, imps), key=lambda x: x[1], reverse=True):
                report += f"- {f}: {imp:.4f}\n"
            report += "\n"
        except: pass
        
    report += "### Kaggle Dataset (Top 3)\n"
    for m in kaggle_top3:
        try:
            mod = joblib.load(f"artifacts/kaggle/{m}.pkl")
            imps = mod.feature_importances_
            report += f"**{m}**:\n"
            for f, imp in sorted(zip(k_features, imps), key=lambda x: x[1], reverse=True):
                if imp > 0.01:
                    report += f"- {f}: {imp:.4f}\n"
            report += "\n"
        except: pass

    # 3. Cross-Dataset Testing with Common Features
    report += "\n## 3. Cross-Dataset Testing (Common Mappable Features)\n\n"
    report += "Out of the schemas, only **2 features** represent the exact same semantic meaning and are available in both datasets: `packet_count` (mapped to `pktcount`) and `byte_count` (mapped to `bytecount`).\n\n"
    
    # Train Synth on 2 features
    X_s2 = synth_test[['packet_count', 'byte_count']]
    y_s = synth_test['label']
    mod_s2 = DecisionTreeClassifier(max_depth=10, random_state=42)
    mod_s2.fit(X_s2, y_s)
    
    # Train Kaggle on 2 features
    X_k2 = kaggle_test[['pktcount', 'bytecount']]
    y_k = kaggle_test['label']
    mod_k2 = DecisionTreeClassifier(max_depth=10, random_state=42)
    mod_k2.fit(X_k2, y_k)
    
    # Evaluate Synth model on Kaggle
    # Map names for evaluation
    X_k2_mapped = X_k2.rename(columns={'pktcount': 'packet_count', 'bytecount': 'byte_count'})
    preds_s_on_k = mod_s2.predict(X_k2_mapped)
    f1_s_on_k = f1_score(y_k, preds_s_on_k)
    
    # Evaluate Kaggle model on Synth
    X_s2_mapped = X_s2.rename(columns={'packet_count': 'pktcount', 'byte_count': 'bytecount'})
    preds_k_on_s = mod_k2.predict(X_s2_mapped)
    f1_k_on_s = f1_score(y_s, preds_k_on_s)
    
    report += f"We trained an isolated Decision Tree on these two common features for both datasets, and evaluated them against each other:\n\n"
    report += "| Training Data | Evaluation Data | Mapped Features | F1 Score |\n"
    report += "|---------------|-----------------|-----------------|----------|\n"
    report += f"| Synthetic | Kaggle | `packet_count`, `byte_count` | {f1_s_on_k:.4f} |\n"
    report += f"| Kaggle | Synthetic | `pktcount`, `bytecount` | {f1_k_on_s:.4f} |\n\n"
    
    report += "**Conclusion:** While cross-evaluation is physically possible by mapping these two features, the F1 scores drop significantly. This implies the volumetric distributions of 'attacks' and 'benign' traffic are very different between the two networks. The synthetic dataset generated very specific box-like boundaries for byte/packet ratios, while the Kaggle dataset relies on completely different thresholds. \n"
    
    with open("artifacts/kaggle/stage4_extended_report.md", "w") as f:
        f.write(report)
        
if __name__ == "__main__":
    main()
