# System Architecture: ML-Based DDoS Detection, Mitigation & Adaptive Monitoring

## High-Level Overview
This repository implements an OpenFlow 1.3 Software-Defined Networking (SDN) security and telemetry framework using **Mininet**, **Open vSwitch (OVS)**, **Ryu**, **LightGBM**, and **Scikit-Learn** (Python 3.9 compatible). The architecture spans three experimental tracks plus an interactive web console:

1. **Track 1 — Real-Time ML DDoS Detection & Line-Rate Mitigation (`controller/ryu_apps/stats_collector.py`, `topology/topo_iot.py`, `mitigation/flow_rules.py`):**
   - Extracts **18 OpenFlow statistics features** (`configs/feature_schema_kaggle.json`) directly from `OFPFlowStatsReply` and `OFPPortStatsReply` messages on switch `s1` (`IoTTopology`: 1 switch, 10 hosts).
   - **Evolution Note (Phase 1 → Phase 1.5 → Phase 1.5b):** Early prototypes tested a 5-feature DPI pipeline (`ml/preprocessing/feature_utils.py`, deprecated) and an offline Kaggle-trained model (`artifacts/kaggle/best_model.joblib`). Phase 1.5 live validation (`scripts/validate_live.py`, `docs/PHASE_1_5_DECISION.md`) demonstrated severe train/serve distribution shift (`F1 = 0.0665`), prompting scenario-separated retraining on 13 real Mininet IoT runs (`186,899` rows) via `scripts/preprocess_mininet.py` and `scripts/train_and_evaluate_mininet.py`.
   - The champion Mininet **LightGBM** model (`artifacts/models/best_model_mininet.joblib`, threshold `0.500`, `99.14%` full F1 / `95.94%` unseen-attack F1, `0.1524 ms` single-sample latency) drives automated OpenFlow `priority=65535` `DROP` rules with `PROTECTED_IPS` safeguards (`10.0.0.100`).

2. **Track 2 — Adaptive SDN Congestion Monitoring (`adaptive_monitoring/`):**
   - Evaluates control-plane polling overhead vs. congestion detection latency across a **6-switch, 2-path Mininet topology** (`AdaptiveTopo`: primary path `s1 -> s2 -> s3 -> s6` with bottleneck `s2-eth2`; reserved alternate path `s1 -> s4 -> s5 -> s6`).
   - Compares `fixed_0.5`, `fixed_1`, `fixed_2`, hysteresis `threshold` (`>= 60%` down to `0.5s`, 3 polls `< 50%` back to `2.0s`), and EWMA/slope-based `adaptive` polling (`0.25s–2.0s`) across `stable`, `burst`, `ramp`, and `random_mix` traffic patterns, evaluated at both `60%` (`6 Mbps`) and `80%` (`8 Mbps`) thresholds against an independent `100 ms` kernel byte sampler (`sampler_100ms.csv`).
   - Synchronizes Mininet traffic onset with the Ryu controller via `/tmp/adm_config.json` warmup handshakes.

3. **Track 3 — Integrated IoT Adaptive ML Defense (`controller/ddos_detector.py`, `scripts/run_iot_adaptive_eval.py`, `scripts/evaluate_iot_classification.py`):**
   - Bridges Track 1 and Track 2 on `IoTTopology` via `LiveDDoSDetectorApp`, combining `StatsCollectorApp` + Mininet LightGBM + `mitigation/flow_rules.py` with a **4-signal urgency fusion** adapter (`port_util`, `packetins`, `active_flows`, `attack_boost`) importing interval policies from `adaptive_monitoring/logic.py`.
   - Evaluated across mitigation-enabled (`artifacts/iot_adaptive_v2/`) and detection-only (`artifacts/iot_adaptive_detection_only/`, `--disable-mitigation`) 16-cell suites with per-flow ML prediction auditing (`flow_predictions.csv`, `artifacts/track3_final_comparison_report.md`).

4. **Interactive 6-Switch IoT Monitoring & Defense Dashboard (`dashboard/`):**
   - Combines the 6-switch dual-path core (`s1`–`s6`) with 9 IoT edge/core hosts (`dashboard/topology_6sw_iot.py`) and a zero-dependency Python stdlib HTTP + SVG web console (`dashboard/server.py`, `dashboard/static/`).
   - Runs in **Simulation Mode (`--simulate`)** on macOS/Windows/Linux using `adaptive_monitoring/logic.py` formulas, or **Live Mininet + Ryu Mode (`--live`)** paired with `dashboard/ryu_demo_app.py` via `/tmp/sdn_dashboard_cmd.json` and `/tmp/sdn_dashboard_state.json`, supporting live strategy switching, per-host flood injection, and `ACTIVE` → `INACTIVE` OpenFlow `DROP` flagging.

---

## Live Control-Plane Workflow
1. **Switch Telemetry Collection:** Ryu polls `OFPPortStatsRequest` (and `OFPFlowStatsRequest` in Track 1/3 & Dashboard live mode) at the currently scheduled interval $T_k$.
2. **Feature / Utilization Computation:**
   - **Track 2:** Computes bottleneck link utilization `util` on `s2-eth2`, updates EWMA $\bar{U}_k$ and slope, and computes $T_{k+1} \in [0.25, 2.0]\text{ s}$.
   - **Track 1 / Track 3:** `StatsFeatureEngine` buffers multipart `FlowStatsReply` entries, computes all 18 features (including bidirectional `Pairflow` and `pktrate`), filters non-IP/protected/volumetric-guard flows, and runs LightGBM inference.
3. **Mitigation & State Sync:** On attack detection (or operator flag in `dashboard/`), `install_drop_rule()` pushes a `priority=65535` OpenFlow `FlowMod` drop rule for `ipv4_src` on the edge switch, neutralizing traffic at line rate while protecting gateway IPs.
