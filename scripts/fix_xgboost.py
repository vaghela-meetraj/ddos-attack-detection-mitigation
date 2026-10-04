import pandas as pd
import numpy as np
import json
from xgboost import XGBClassifier
from sklearn.model_selection import RandomizedSearchCV, TimeSeriesSplit
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, average_precision_score, confusion_matrix
import joblib

def main():
    print("Loading data...")
    train_df = pd.read_csv('data/processed/kaggle/train.csv')
    test_df = pd.read_csv('data/processed/kaggle/test.csv')
    
    with open('configs/feature_schema_kaggle.json', 'r') as f:
        schema = json.load(f)
        features = [col['name'] for col in schema['features']]
        
    X_train = train_df[features]
    y_train = train_df['label']
    X_test = test_df[features]
    y_test = test_df['label']
    
    # Calculate scale_pos_weight
    neg = (y_train == 0).sum()
    pos = (y_train == 1).sum()
    spw = neg / pos
    print(f"Calculated scale_pos_weight: {spw:.3f}")
    
    model = XGBClassifier(eval_metric='logloss', scale_pos_weight=spw)
    
    param_grid = {
        'n_estimators': [50, 100],
        'learning_rate': [0.1, 0.2],
        'max_depth': [3, 5]
    }
    
    tscv = TimeSeriesSplit(n_splits=3)
    # Check split sizes
    print("\nTimeSeriesSplit Fold Sizes (Train, Val):")
    for i, (tr_idx, val_idx) in enumerate(tscv.split(X_train)):
        y_tr = y_train.iloc[tr_idx]
        y_v = y_train.iloc[val_idx]
        print(f"Fold {i+1}: Train={len(tr_idx)} (Attack {y_tr.mean():.2f}), Val={len(val_idx)} (Attack {y_v.mean():.2f})")
    
    print("\nTuning XGBoost...")
    # Cap search at 15 iters (grid is only 8 anyway), 3 folds, n_jobs=2 max
    search = RandomizedSearchCV(model, param_distributions=param_grid, n_iter=8, cv=tscv, scoring='f1', n_jobs=2, random_state=42)
    search.fit(X_train, y_train)
    
    best_model = search.best_estimator_
    
    preds = best_model.predict(X_test)
    probs = best_model.predict_proba(X_test)[:, 1]
    
    cm = confusion_matrix(y_test, preds)
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn)
    prauc = average_precision_score(y_test, probs)
    f1 = f1_score(y_test, preds)
    
    print(f"\nResults:")
    print(f"FPR: {fpr:.4f}")
    print(f"PR-AUC: {prauc:.4f}")
    print(f"F1: {f1:.4f}")
    print(f"Best params: {search.best_params_}")
    
    joblib.dump(best_model, "artifacts/kaggle/xgboost.pkl")

if __name__ == "__main__":
    main()
