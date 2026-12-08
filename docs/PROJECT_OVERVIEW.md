# Overview
Simulation of ML-based DDoS detection, automated line-rate mitigation, and adaptive control-plane monitoring in SDN-based IoT networks.
Stack: Mininet + Open vSwitch + Ryu (OpenFlow 1.3) on Ubuntu Linux; ML & evaluation in Python 3.9.

## Project Evolution & Completed Tracks
- **Phase 1 (Offline ML Benchmarks):** Synthetic DPI prototype (deprecated) and Kaggle SDN DDoS 18-feature evaluation across 10+ classifiers (`artifacts/kaggle/best_model.joblib`, LightGBM F1 = 0.894).
- **Phase 1.5 (Live Mininet Skew Audit):** Built 1-switch, 10-host `IoTTopology` (`topology/topo_iot.py`) and `StatsCollectorApp` (`controller/ryu_apps/stats_collector.py`). Live validation (`scripts/validate_live.py`, `docs/PHASE_1_5_DECISION.md`) revealed severe Kaggle-to-Mininet distribution shift (F1 = 0.0665).
- **Phase 1.5b / Track 1 (Mininet ML Detection & Mitigation):** Retrained LightGBM & Random Forest on 13 scenario-separated Mininet runs (`186,899` rows; LightGBM 99.14% full F1, 95.94% unseen F1, 0.1524 ms latency) saved to `artifacts/models/best_model_mininet.joblib`, paired with OpenFlow `priority=65535` `DROP` rules (`mitigation/flow_rules.py`).
- **Track 2 (Adaptive SDN Congestion Monitoring):** Built 6-switch, 2-path `AdaptiveTopo` (`adaptive_monitoring/`) comparing `fixed_0.5`, `fixed_1`, `fixed_2`, `threshold`, and EWMA/slope `adaptive` polling against a 100 ms kernel sampler across `stable`, `burst`, `ramp`, and `random_mix` patterns plus 60%/80% multi-threshold episode evaluation.
- **Track 3 (Integrated IoT Adaptive Defense):** Combined Track 1 LightGBM + `DROP` mitigation with Track 2 adaptive polling via 4-signal urgency fusion (`controller/ddos_detector.py`), validated across mitigation-enabled (`artifacts/iot_adaptive_v2/`) and detection-only (`artifacts/iot_adaptive_detection_only/`) suites (`artifacts/track3_final_comparison_report.md`).
- **Interactive Web Dashboard (`dashboard/`):** Implemented a 6-switch dual-path IoT monitoring and defense console (`dashboard/server.py`, `dashboard/ryu_demo_app.py`, `dashboard/topology_6sw_iot.py`, `dashboard/static/`) supporting both standalone Simulation mode and Live Mininet + Ryu mode.
