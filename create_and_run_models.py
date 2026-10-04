import os
import subprocess
import sys
import argparse

template = """import argparse
import pandas as pd
import numpy as np
from sklearn.model_selection import RandomizedSearchCV, TimeSeriesSplit
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
import joblib
import os
import warnings
warnings.filterwarnings('ignore')

parser = argparse.ArgumentParser()
parser.add_argument('--dataset', type=str, default='synthetic', choices=['synthetic', 'kaggle'])
args = parser.parse_args()

dataset = args.dataset

# 1. Load Data
if dataset == 'synthetic':
    train_df = pd.read_csv('data/processed/train.csv')
    test_df = pd.read_csv('data/processed/test.csv')
    unseen_df = pd.read_csv('data/processed/test_unseen.csv')
    features = ['packet_count', 'byte_count', 'syn_ratio', 'asym_flow_ratio', 'src_ip_entropy']
    out_dir = 'ml/models/results'
else:
    train_df = pd.read_csv('data/processed/kaggle/train.csv')
    test_df = pd.read_csv('data/processed/kaggle/test.csv')
    # Use val.csv for the unseen/val metric slot
    unseen_df = pd.read_csv('data/processed/kaggle/val.csv')
    import json
    with open('configs/feature_schema_kaggle.json', 'r') as f:
        schema = json.load(f)
        features = [col['name'] for col in schema['features']]
    out_dir = 'artifacts/kaggle'

os.makedirs(out_dir, exist_ok=True)

X_train = train_df[features]
y_train = train_df['label']
X_test = test_df[features]
y_test = test_df['label']
X_unseen = unseen_df[features]
y_unseen = unseen_df['label']

# 2. Define Model and Search Space
{model_specific_code}

# 3. Hyperparameter Search
if '{model_name}' == 'isolation_forest':
    X_train_benign = X_train[y_train == 0]
    best_f1 = -1
    best_model = None
    for n_est in [50, 100, 200]:
        for contam in [0.01, 0.05, 0.1]:
            m = model(n_estimators=n_est, contamination=contam, random_state=42)
            m.fit(X_train_benign)
            preds = m.predict(X_test)
            preds = np.where(preds == 1, 0, 1)
            score = f1_score(y_test, preds, zero_division=0)
            if score > best_f1:
                best_f1 = score
                best_model = m
else:
    tscv = TimeSeriesSplit(n_splits=3)
    search = RandomizedSearchCV(model, param_distributions=param_grid, n_iter=10, cv=tscv, scoring='f1', n_jobs=-1, random_state=42)
    search.fit(X_train, y_train)
    best_model = search.best_estimator_

# 4. Evaluation
if '{model_name}' == 'isolation_forest':
    y_pred = best_model.predict(X_test)
    y_pred = np.where(y_pred == 1, 0, 1)
    y_pred_unseen = best_model.predict(X_unseen)
    y_pred_unseen = np.where(y_pred_unseen == 1, 0, 1)
else:
    y_pred = best_model.predict(X_test)
    y_pred_unseen = best_model.predict(X_unseen)

acc = accuracy_score(y_test, y_pred)
f1 = f1_score(y_test, y_pred, zero_division=0)
prec = precision_score(y_test, y_pred, zero_division=0)
rec = recall_score(y_test, y_pred, zero_division=0)

acc_unseen = accuracy_score(y_unseen, y_pred_unseen)
f1_unseen = f1_score(y_unseen, y_pred_unseen, zero_division=0)

# 5. Save model and results
joblib.dump(best_model, f'{{out_dir}}/{model_name}.pkl')

with open(f'{{out_dir}}/{model_name}_metrics.csv', 'w') as f:
    f.write(f"'{model_name}',{{acc}},{{f1}},{{prec}},{{rec}},{{acc_unseen}},{{f1_unseen}}\\n")
"""

models = {
    'random_forest': """from sklearn.ensemble import RandomForestClassifier
model = RandomForestClassifier()
param_grid = {'n_estimators': [50, 100], 'max_depth': [10, 20], 'min_samples_split': [2, 5]}
""",
    'decision_tree': """from sklearn.tree import DecisionTreeClassifier
model = DecisionTreeClassifier()
param_grid = {'max_depth': [10, 20, 50], 'min_samples_split': [2, 5]}
"""
}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--dataset', default='kaggle', choices=['synthetic', 'kaggle'])
    args = parser.parse_args()
    
    scripts = []
    for name, code in models.items():
        script_code = template.format(model_specific_code=code, model_name=name)
        script_path = f"ml/models/train_{name}.py"
        with open(script_path, "w") as f:
            f.write(script_code)
        scripts.append(script_path)
        
    print(f"Generated all scripts. Running them now for dataset: {args.dataset}...")
    
    out_dir = 'artifacts/kaggle' if args.dataset == 'kaggle' else 'ml/models/results'
    os.makedirs(out_dir, exist_ok=True)
    
    for script in scripts:
        print(f"Running {script}...")
        subprocess.run([sys.executable, script, "--dataset", args.dataset], check=True)
        
    print("Compiling results...")
    results = []
    for name in models.keys():
        with open(f"{out_dir}/{name}_metrics.csv", "r") as f:
            results.append(f.read().strip())
            
    print("\n\n=== RESULTS TABLE ===")
    print(f"{'Model':<20} | {'Acc':<6} | {'F1':<6} | {'Prec':<6} | {'Rec':<6} | {'Val Acc':<10} | {'Val F1':<10}")
    print("-" * 80)
    for res in results:
        parts = res.split(',')
        m_name = parts[0].replace("'", "")
        acc, f1, prec, rec, u_acc, u_f1 = [float(x) for x in parts[1:]]
        print(f"{m_name:<20} | {acc:.4f} | {f1:.4f} | {prec:.4f} | {rec:.4f} | {u_acc:.4f}    | {u_f1:.4f}")

if __name__ == "__main__":
    main()
