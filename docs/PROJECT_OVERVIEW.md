# Overview
Simulation of DDoS detection and mitigation in SDN-based IoT networks.
Stack: Mininet + Ryu (OpenFlow 1.3) on Ubuntu; ML developed in Python.
Phase 1 (now): data generation, training of many ML models, comparison, selection,
and a drop-in inference module. Phase 2: Mininet topology + Ryu app. Phase 3: mitigation. Phase 4: dashboard.
Goal: compare algorithms fairly, pick the best by recall, FPR, F1, latency, and generalization to unseen attacks.
Phase 1 completed: data/raw/*.csv generated, feature extraction designed, schema mapping verified, 10 models trained and compared.
Best model: LightGBM (F1 score = 0.894, FPR = 0.8%). artifacts/kaggle/best_model.joblib ready.
Next: Phase 2 (topology + Ryu app) and Phase 3 (mitigation). 