import pandas as pd
import numpy as np
import json
import joblib
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, confusion_matrix
import time

def main():
    print("Loading data...")
    val_df = pd.read_csv('data/processed/kaggle/val.csv')
    test_df = pd.read_csv('data/processed/kaggle/test.csv')
    
    with open('configs/feature_schema_kaggle.json', 'r') as f:
        schema = json.load(f)
        features = [col['name'] for col in schema['features']]
        
    X_val = val_df[features]
    y_val = val_df['label']
    X_test = test_df[features]
    y_test = test_df['label']
    
    models = ['logreg', 'naive_bayes', 'knn', 'decision_tree', 'random_forest', 'extra_trees', 'gradient_boosting', 'xgboost', 'lightgbm']
    
    print("\n=== Threshold Tuning (FPR <= 2%) ===")
    
    results = []
    for m_name in models:
        try:
            model = joblib.load(f"artifacts/kaggle/{m_name}.pkl")
            
            # Get validation probabilities
            if hasattr(model, "predict_proba"):
                val_probs = model.predict_proba(X_val)[:, 1]
                test_probs = model.predict_proba(X_test)[:, 1]
            elif hasattr(model, "decision_function"):
                val_probs = model.decision_function(X_val)
                test_probs = model.decision_function(X_test)
                # scale to 0-1 loosely if needed, but thresholds don't have to be 0-1
            else:
                continue
                
            # Find threshold on Val
            # Sort unique probabilities
            thresholds = np.sort(np.unique(val_probs))
            best_thresh = thresholds[-1] # Default to max (most conservative)
            
            for thresh in thresholds:
                preds = (val_probs >= thresh).astype(int)
                cm = confusion_matrix(y_val, preds)
                tn, fp, fn, tp = cm.ravel()
                fpr = fp / (fp + tn) if (fp+tn) > 0 else 0
                if fpr <= 0.02:
                    best_thresh = thresh
                    break
                    
            # Evaluate on Test with best_thresh
            test_preds = (test_probs >= best_thresh).astype(int)
            cm_test = confusion_matrix(y_test, test_preds)
            tn, fp, fn, tp = cm_test.ravel()
            test_fpr = fp / (fp + tn) if (fp+tn) > 0 else 0
            
            prec = precision_score(y_test, test_preds, zero_division=0)
            rec = recall_score(y_test, test_preds, zero_division=0)
            f1 = f1_score(y_test, test_preds, zero_division=0)
            
            # Latency (predict test)
            t0 = time.perf_counter()
            model.predict(X_test.iloc[[0]])
            lat = (time.perf_counter() - t0) * 1000
            
            pass_rule = "PASS" if (test_fpr <= 0.02 and lat <= 5.0) else "FAIL"
            
            results.append((m_name, best_thresh, test_fpr, rec, prec, f1, lat, pass_rule))
        except Exception as e:
            print(f"Error on {m_name}: {e}")
            
    print(f"{'Model':<18} | {'Thresh':<8} | {'FPR':<6} | {'Recall':<6} | {'Prec':<6} | {'F1':<6} | {'Lat(ms)':<8} | {'Rule'}")
    print("-" * 85)
    for res in results:
        m, th, fpr, rec, prec, f1, lat, p = res
        print(f"{m:<18} | {th:<8.3f} | {fpr:<6.3f} | {rec:<6.3f} | {prec:<6.3f} | {f1:<6.3f} | {lat:<8.3f} | {p}")

if __name__ == "__main__":
    main()
