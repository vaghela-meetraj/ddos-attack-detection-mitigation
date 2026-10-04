import pandas as pd
import numpy as np
import json
import joblib
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import GradientBoostingClassifier
from lightgbm import LGBMClassifier
from sklearn.metrics import f1_score, recall_score, confusion_matrix

def eval_thresh(y_true, probs, thresh):
    preds = (probs >= thresh).astype(int)
    cm = confusion_matrix(y_true, preds)
    tn, fp, fn, tp = cm.ravel() if cm.shape == (2,2) else (0,0,0,0)
    fpr = fp / (fp + tn) if (fp+tn) > 0 else 0
    rec = recall_score(y_true, preds, zero_division=0)
    f1 = f1_score(y_true, preds, zero_division=0)
    return fpr, rec, f1

def find_tuned_thresh(y_val, val_probs):
    thresholds = np.sort(np.unique(val_probs))
    best_thresh = thresholds[-1]
    for th in thresholds:
        preds = (val_probs >= th).astype(int)
        cm = confusion_matrix(y_val, preds)
        tn, fp, fn, tp = cm.ravel() if cm.shape == (2,2) else (0,0,0,0)
        fpr = fp / (fp + tn) if (fp+tn) > 0 else 0
        if fpr <= 0.02:
            best_thresh = th
            break
    return best_thresh

def main():
    print("Loading data...")
    train_df = pd.read_csv('data/processed/kaggle/train.csv')
    val_df = pd.read_csv('data/processed/kaggle/val.csv')
    test_df = pd.read_csv('data/processed/kaggle/test.csv')
    
    with open('configs/feature_schema_kaggle.json', 'r') as f:
        schema = json.load(f)
        all_features = [col['name'] for col in schema['features']]
        
    features = [f for f in all_features if f not in ['Protocol', 'port_no']]
    print(f"Original feature count: {len(all_features)}")
    print(f"Robustness feature count: {len(features)}")
    print(f"Features used: {features}")
    
    X_train, y_train = train_df[features], train_df['label']
    X_val, y_val = val_df[features], val_df['label']
    X_test, y_test = test_df[features], test_df['label']
    
    models = ['decision_tree', 'gradient_boosting', 'lightgbm']
    
    for m_name in models:
        print(f"\n--- {m_name.upper()} ---")
        # Load original model to extract params
        orig_model = joblib.load(f"artifacts/kaggle/{m_name}.pkl")
        params = orig_model.get_params()
        # Remove any n_jobs or set to 2
        if 'n_jobs' in params:
            params['n_jobs'] = 2
            
        print(f"Retraining with params: {params}")
        if m_name == 'decision_tree':
            mod = DecisionTreeClassifier(**params)
        elif m_name == 'gradient_boosting':
            mod = GradientBoostingClassifier(**params)
        elif m_name == 'lightgbm':
            mod = LGBMClassifier(**params)
            
        mod.fit(X_train, y_train)
        
        if hasattr(mod, "predict_proba"):
            val_probs = mod.predict_proba(X_val)[:, 1]
            test_probs = mod.predict_proba(X_test)[:, 1]
        else:
            val_probs = mod.decision_function(X_val)
            test_probs = mod.decision_function(X_test)
            
        # Default threshold is 0.5 (or 0.0 for decision function)
        def_th = 0.5 if hasattr(mod, "predict_proba") else 0.0
        fpr_def, rec_def, f1_def = eval_thresh(y_test, test_probs, def_th)
        print(f"DEFAULT THRESHOLD ({def_th}):")
        print(f"  FPR: {fpr_def:.4f}, Recall: {rec_def:.4f}, F1: {f1_def:.4f}")
        
        # Tuned threshold
        tuned_th = find_tuned_thresh(y_val, val_probs)
        fpr_t, rec_t, f1_t = eval_thresh(y_test, test_probs, tuned_th)
        print(f"TUNED THRESHOLD ({tuned_th:.4f}):")
        print(f"  FPR: {fpr_t:.4f}, Recall: {rec_t:.4f}, F1: {f1_t:.4f}")
        
        # Save model if it's gb or lgbm
        if m_name in ['gradient_boosting', 'lightgbm']:
            joblib.dump(mod, f"artifacts/kaggle/{m_name}_robust.pkl")
            with open(f"artifacts/kaggle/{m_name}_robust_meta.json", "w") as f:
                json.dump({"threshold": tuned_th, "features": features, "f1_tuned": f1_t}, f)

if __name__ == "__main__":
    main()
