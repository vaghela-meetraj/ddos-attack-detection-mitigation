import os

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

if dataset == 'synthetic':
    train_df = pd.read_csv('data/processed/train.csv')
    test_df = pd.read_csv('data/processed/test.csv')
    unseen_df = pd.read_csv('data/processed/test_unseen.csv')
    features = ['packet_count', 'byte_count', 'syn_ratio', 'asym_flow_ratio', 'src_ip_entropy']
    out_dir = 'ml/models/results'
else:
    train_df = pd.read_csv('data/processed/kaggle/train.csv')
    test_df = pd.read_csv('data/processed/kaggle/test.csv')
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

{model_specific_code}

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

joblib.dump(best_model, f'{{out_dir}}/{model_name}.pkl')

with open(f'{{out_dir}}/{model_name}_metrics.csv', 'w') as f:
    f.write(f"'{model_name}',{{acc}},{{f1}},{{prec}},{{rec}},{{acc_unseen}},{{f1_unseen}}\\n")
"""

models = {
    'random_forest': """from sklearn.ensemble import RandomForestClassifier\nmodel = RandomForestClassifier()\nparam_grid = {'n_estimators': [50, 100, 200], 'max_depth': [None, 10, 20, 30], 'min_samples_split': [2, 5, 10]}""",
    'logreg': """from sklearn.linear_model import LogisticRegression\nfrom sklearn.preprocessing import StandardScaler\nfrom sklearn.pipeline import Pipeline\nmodel = Pipeline([('scaler', StandardScaler()), ('clf', LogisticRegression(max_iter=1000))])\nparam_grid = {'clf__C': [0.01, 0.1, 1.0, 10.0], 'clf__solver': ['lbfgs', 'liblinear']}""",
    'decision_tree': """from sklearn.tree import DecisionTreeClassifier\nmodel = DecisionTreeClassifier()\nparam_grid = {'max_depth': [None, 10, 20, 50], 'min_samples_split': [2, 5, 10]}""",
    'extra_trees': """from sklearn.ensemble import ExtraTreesClassifier\nmodel = ExtraTreesClassifier()\nparam_grid = {'n_estimators': [50, 100, 200], 'max_depth': [None, 10, 20], 'min_samples_split': [2, 5, 10]}""",
    'gradient_boosting': """from sklearn.ensemble import GradientBoostingClassifier\nmodel = GradientBoostingClassifier()\nparam_grid = {'n_estimators': [50, 100, 200], 'learning_rate': [0.01, 0.1, 0.2], 'max_depth': [3, 5, 10]}""",
    'xgboost': """from xgboost import XGBClassifier\nmodel = XGBClassifier(eval_metric='logloss')\nparam_grid = {'n_estimators': [50, 100, 200], 'learning_rate': [0.01, 0.1, 0.2], 'max_depth': [3, 5, 10]}""",
    'lightgbm': """from lightgbm import LGBMClassifier\nmodel = LGBMClassifier()\nparam_grid = {'n_estimators': [50, 100, 200], 'learning_rate': [0.01, 0.1, 0.2], 'max_depth': [-1, 5, 10]}""",
    'svm': """from sklearn.svm import SVC\nfrom sklearn.preprocessing import StandardScaler\nfrom sklearn.pipeline import Pipeline\nmodel = Pipeline([('scaler', StandardScaler()), ('clf', SVC())])\nparam_grid = {'clf__C': [0.1, 1, 10], 'clf__kernel': ['linear', 'rbf']}""",
    'knn': """from sklearn.neighbors import KNeighborsClassifier\nfrom sklearn.preprocessing import StandardScaler\nfrom sklearn.pipeline import Pipeline\nmodel = Pipeline([('scaler', StandardScaler()), ('clf', KNeighborsClassifier())])\nparam_grid = {'clf__n_neighbors': [3, 5, 7, 9], 'clf__weights': ['uniform', 'distance']}""",
    'naive_bayes': """from sklearn.naive_bayes import GaussianNB\nmodel = GaussianNB()\nparam_grid = {'var_smoothing': [1e-9, 1e-8, 1e-7]}""",
    'mlp': """from sklearn.neural_network import MLPClassifier\nfrom sklearn.preprocessing import StandardScaler\nfrom sklearn.pipeline import Pipeline\nmodel = Pipeline([('scaler', StandardScaler()), ('clf', MLPClassifier(max_iter=500))])\nparam_grid = {'clf__hidden_layer_sizes': [(50,), (100,), (50, 50)], 'clf__alpha': [0.0001, 0.001, 0.01]}""",
    'isolation_forest': """from sklearn.ensemble import IsolationForest\nmodel = IsolationForest\nparam_grid = {}"""
}

for name, code in models.items():
    with open(f"ml/models/train_{name}.py", "w") as f:
        f.write(template.format(model_specific_code=code, model_name=name))

print("12 Model scripts generated successfully.")
