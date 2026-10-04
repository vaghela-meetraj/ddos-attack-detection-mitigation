import pandas as pd
import json
import joblib
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import GradientBoostingClassifier
from lightgbm import LGBMClassifier
from sklearn.metrics import f1_score
from sklearn.model_selection import RandomizedSearchCV, TimeSeriesSplit

def train_and_eval(name, model, param_grid, X_train, y_train, X_test, y_test):
    tscv = TimeSeriesSplit(n_splits=3)
    search = RandomizedSearchCV(model, param_distributions=param_grid, n_iter=5, cv=tscv, scoring='f1', n_jobs=2, random_state=42)
    search.fit(X_train, y_train)
    best = search.best_estimator_
    preds = best.predict(X_test)
    return f1_score(y_test, preds)

def main():
    print("Loading data...")
    train_df = pd.read_csv('data/processed/kaggle/train.csv')
    test_df = pd.read_csv('data/processed/kaggle/test.csv')
    
    with open('configs/feature_schema_kaggle.json', 'r') as f:
        schema = json.load(f)
        features = [col['name'] for col in schema['features'] if col['name'] not in ['Protocol', 'port_no']]
        
    X_train = train_df[features]
    y_train = train_df['label']
    X_test = test_df[features]
    y_test = test_df['label']
    
    models = {
        'decision_tree': (DecisionTreeClassifier(), {'max_depth': [10, 20, 50], 'min_samples_split': [2, 5]}),
        'gradient_boosting': (GradientBoostingClassifier(), {'n_estimators': [50, 100], 'learning_rate': [0.1, 0.2], 'max_depth': [3, 5]}),
        'lightgbm': (LGBMClassifier(), {'n_estimators': [50, 100], 'learning_rate': [0.1, 0.2], 'max_depth': [-1, 5]})
    }
    
    print("\nRobustness Check (Without Protocol & port_no):")
    for name, (mod, grid) in models.items():
        f1 = train_and_eval(name, mod, grid, X_train, y_train, X_test, y_test)
        print(f"{name}: {f1:.4f}")

if __name__ == "__main__":
    main()
