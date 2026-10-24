# Selection rule
compare_models.py reads all *_metrics.json and outputs comparison.csv, comparison.md and charts.
Score = 0.35*recall_unseen + 0.25*F1_test + 0.15*(1-FPR) + 0.15*PR-AUC + 0.10*latency_score.
Reject any model with FPR > 2% or latency > 5 ms/sample. Best model is copied to artifacts/models/best_model.joblib
with best_model_meta.json (name, features order, version, threshold).
Also produce a written recommendation with trade-offs (e.g., RF vs XGBoost vs MLP).