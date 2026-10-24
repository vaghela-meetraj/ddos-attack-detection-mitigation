# Pipeline
1. preprocess.py: load CSV, validate vs feature_schema.json, split by scenario:
   train (60% of runs), val (20%), test (20%), plus hold-out test = attack types never seen in training.
2. Each train_*.py: sklearn Pipeline(scaler if needed + model); hyperparameter search with
   RandomizedSearchCV / Optuna using GroupKFold (groups=run_id), scoring = f1 (and recall tracked).
   Handle imbalance with class_weight / scale_pos_weight.
3. Save: artifacts/models/<name>.joblib, artifacts/reports/<name>_metrics.json, plots.
4. Metrics: accuracy, precision, recall, F1, ROC-AUC, PR-AUC, FPR, FNR, confusion matrix,
   train time, inference latency per sample (ms), model size (KB).
5. Evaluate on: (a) standard test, (b) unseen-attack hold-out, (c) imbalanced 95/5 test, (d) noisy-feature test.
6. Check overfitting: train vs val gap; learning curves.