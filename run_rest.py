import subprocess
import sys

models = [
    'decision_tree',
    'extra_trees',
    'gradient_boosting',
    'xgboost',
    'lightgbm',
    'knn',
    'naive_bayes',
    'isolation_forest'
]

for m in models:
    print(f"--- Running {m} ---")
    script = f"ml/models/train_{m}.py"
    try:
        subprocess.run([sys.executable, script, "--dataset", "kaggle"], check=True)
    except Exception as e:
        print(f"Error running {m}: {e}")

print("Compiling results...")
results = []
all_models = ['random_forest', 'logreg'] + models

for name in all_models:
    try:
        with open(f"artifacts/kaggle/{name}_metrics.csv", "r") as f:
            results.append(f.read().strip())
    except Exception as e:
        pass

print("\n\n=== FINAL RESULTS TABLE ===")
print(f"{'Model':<20} | {'Acc':<6} | {'F1':<6} | {'Prec':<6} | {'Rec':<6} | {'Val Acc':<10} | {'Val F1':<10}")
print("-" * 80)
for res in results:
    parts = res.split(',')
    m_name = parts[0].replace("'", "")
    acc, f1, prec, rec, u_acc, u_f1 = [float(x) for x in parts[1:]]
    print(f"{m_name:<20} | {acc:.4f} | {f1:.4f} | {prec:.4f} | {rec:.4f} | {u_acc:.4f}    | {u_f1:.4f}")
