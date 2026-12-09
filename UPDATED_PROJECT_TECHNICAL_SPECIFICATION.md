# Updated Project Technical Specification: DDoS Attack Detection, Mitigation, and Adaptive Monitoring in SDN-Based IoT Networks

**Audit Metadata**
- **Repository:** `ddos-attack-detection-mitigation` (`origin`: `https://github.com/vaghela-meetraj/ddos-attack-detection-mitigation`)
- **Git Commit (HEAD):** `d0fd9d0a7bbe97a818dcbd0813c9d12afc9d4d7c` (`d0fd9d0`, branch `main`)
- **Audit Date:** `2026-12-05`
- **Scope:** Authoritative source-code, configuration, model-artifact, and raw experimental-artifact audit across all three project tracks, including historical baselines (`artifacts/iot_adaptive/`), Track 3 mitigation-enabled re-evaluation (`artifacts/iot_adaptive_v2/`), and Track 3 detection-only evaluation (`artifacts/iot_adaptive_detection_only/`). All claims below are verified directly against current repository files, raw CSVs, JSON manifests/summaries, and model metadata.

---

## 1. Project Overview

This repository implements an OpenFlow 1.3 Software-Defined Networking (SDN) adaptive telemetry and security framework built with Python 3.9, Mininet, Open vSwitch (OVS), Ryu, LightGBM, and Scikit-Learn. Centered on the primary proposal objective (*"An Adaptive Monitoring Framework for Software-Defined Networks: Balancing Control-Plane Overhead and Congestion Detection Latency"*), the codebase comprises three distinct experimental tracks:

1. **Track 1 — ML-Based DDoS Detection on Mininet IoT Traffic (Phase 1.5 / 1.5b):**
   - Extracts 18 OpenFlow flow/port features (`configs/feature_schema_kaggle.json`) via `controller/ryu_apps/stats_collector.py` (`StatsFeatureEngine`, `StatsCollectorApp`).
   - After an initial Kaggle-to-Mininet transfer failure (`artifacts/live/live_summary.md`, `docs/PHASE_1_5_DECISION.md`: 18-feature Kaggle model F1 = `0.0665` raw on live Mininet data), LightGBM and Random Forest were retrained directly on scenario-separated Mininet runs (`186,899` rows across 13 runs) using `scripts/preprocess_mininet.py` and `scripts/train_and_evaluate_mininet.py`.
2. **Track 2 — Adaptive Congestion Monitoring Framework (`adaptive_monitoring/`, Primary Objective):**
   - Evaluates control-plane OpenFlow `PortStats` polling overhead versus bottleneck congestion detection latency, throughput, RTT, packet loss, and controller CPU time on a 6-switch, 2-path Mininet topology (`adaptive_monitoring/topology.py`: `AdaptiveTopo`).
   - Note: Track 2 detects **link congestion** ($\ge 80\%$ utilization on bottleneck interface `s2-eth2`), **not** DDoS attacks.
   - Evaluated across 57 valid experiments (45 baseline replicated runs across 5 strategies (`fixed_0.5`, `fixed_1`, `fixed_2`, `threshold`, `adaptive`) $\times$ 3 traffic patterns (`stable`, `burst`, `ramp`) $\times$ 3 repeats + 12 capacity/burst-duration parameter sweep runs), plus 1 excluded 60-second smoke test (`smoke_burst_adaptive`).
3. **Track 3 — Integrated IoT Adaptive ML DDoS Detection & Mitigation (`controller/ddos_detector.py`, `scripts/run_iot_adaptive_eval.py`, `scripts/evaluate_iot_classification.py`):**
   - Combines the Mininet-trained LightGBM DDoS detector (`artifacts/models/best_model_mininet.joblib`, threshold `0.500`), proactive OVS `DROP` flow rule installation (`mitigation/flow_rules.py`), and a 4-signal urgency fusion polling adapter on the 1-switch, 10-host IoT edge topology (`topology/topo_iot.py`: `IoTTopology`).
   - Evaluated across **three separate 16-run experiment directories** ($N=1$ per cell, preserved independently without merging):
     1. **Historical Baseline (`artifacts/iot_adaptive/`):** `fixed_5`, `fixed_1`, `threshold`, `adaptive` with mitigation enabled (operational metrics only; no `flow_predictions.csv`).
     2. **Mitigation-Enabled Re-Evaluation (`artifacts/iot_adaptive_v2/`):** `fixed_2`, `fixed_1`, `threshold`, `adaptive` with mitigation enabled (`DROP` active) and per-flow ML prediction logging (`flow_predictions.csv`).
     3. **Detection-Only Evaluation (`artifacts/iot_adaptive_detection_only/`):** `fixed_2`, `fixed_1`, `threshold`, `adaptive` with automatic `DROP` rule installation disabled (`--disable-mitigation`), continuing ML inference across all eligible flows throughout each 40 s run.

---

## 2. System Architecture

### 2.1 Track 1 & Track 3 IoT Edge Topology (`topology/topo_iot.py:IoTTopology`)
- **Switch:** 1 OpenFlow 1.3 OVS switch `s1` (`dpid="0000000000000001"`, `protocols="OpenFlow13"`).
- **Victim / Edge Gateway (`1` host):** `h_server` (`10.0.0.100/24`, MAC `00:00:00:00:00:64`), `bw=1000 Mbps`, `delay="1ms"`, `max_queue_size=1000`.
- **Legitimate IoT Nodes (`6` hosts):**
  - `h_sensor1`–`h_sensor4` (`10.0.0.1`–`10.0.0.4/24`), `bw=10 Mbps`, `delay="5ms"`, `max_queue_size=100`.
  - `h_camera1` (`10.0.0.5/24`), `bw=100 Mbps`, `delay="2ms"`, `max_queue_size=500`.
  - `h_user1` (`10.0.0.6/24`), `bw=100 Mbps`, `delay="2ms"`, `max_queue_size=500`.
- **Attacker Bots (`3` hosts):**
  - `h_att1` (`10.0.0.11/24`), `h_att2` (`10.0.0.12/24`), `h_att3` (`10.0.0.13/24`), `bw=100 Mbps`, `delay="1ms"`, `max_queue_size=1000`.
- **Controller Connection:** Remote Ryu controller over TCP port `6653` (`127.0.0.1:6653`).

### 2.2 Track 2 Multi-Path Topology (`adaptive_monitoring/topology.py:AdaptiveTopo`)
- **Switches:** 6 OpenFlow 1.3 switches `s1`–`s6` (`dpid` `0000000000000001`–`0000000000000006`, `failMode="secure"`).
- **Hosts:** `h1` (`10.0.0.1/24`), `h2` (`10.0.0.2/24`) at `s1`; `h3` (`10.0.0.3/24`), `h4` (`10.0.0.4/24`) at `s6`.
- **Paths & Links:** Primary path `s1 -> s2 -> s3 -> s6` and alternate path `s1 -> s4 -> s5 -> s6` (default `bw=10.0 Mbps`, `delay="2ms"`).
- **Important Architectural Note:** In `adaptive_monitoring/ryu_app.py` (`RULES`, line 18), static proactive rules pin all `h1/h2 <-> h3/h4` traffic onto the primary path (`s1 <-> s2 <-> s3 <-> s6`). The alternate path is explicitly documented in `adaptive_monitoring/topology.py:1` as *"reserved for future policies"*—no traffic rerouting occurs.

### 2.3 Control-Plane & Inference Components
- **OpenFlow Telemetry Collector (`controller/ryu_apps/stats_collector.py`):**
  - `StatsCollectorApp._monitor_loop` sends `OFPFlowStatsRequest` and `OFPPortStatsRequest` (`OFPP_ANY`) each poll cycle (`stats_requests_sent += 2` per switch).
  - Buffers multipart `OFPFlowStatsReply` messages (`OFPMPF_REPLY_MORE`), filters out `priority=0` table-miss and `priority=65535` drop rules in `LiveDDoSDetectorApp.flow_stats_reply_handler` (`controller/ddos_detector.py:717`), and calls `StatsFeatureEngine.extract_features_from_flows()`.
  - `packet_in_handler` installs L2/L3+L4 flows at `priority=10` (`idle_timeout = max(20, int(3 * poll_sec))`, falling back to IP-only matches if `flow_count_per_switch[dpid] > 2000`).
- **Live ML Detector & Mitigator (`controller/ddos_detector.py:LiveDDoSDetectorApp`):**
  - Extends `StatsCollectorApp`, loads `artifacts/models/best_model_mininet.joblib` (`controller/ddos_detector.py:256-257`), inspects eligible flow rows in `inspect_and_mitigate_flows()` (`lines 536-715`), optionally logs per-evaluation rows to `flow_predictions.csv`, installs OpenFlow `DROP` rules via `mitigation/flow_rules.py:install_drop_rule()` (unless `disable_mitigation=True` for detection-only runs), computes the 4-signal urgency score, and adjusts `self.poll_sec` dynamically.
- **Standalone Offline/Mock Inference (`ml/inference/detector.py:DDoSDetector`):**
  - Separate class defaulting to `artifacts/kaggle/best_model.joblib` (used by `tests/test_detector.py` with synthetic packet windows or feature vectors; **not** used by `controller/ddos_detector.py`).
- **Dashboard (`dashboard/__init__.py`):** Stub only (`# Stub`); no dashboard UI or REST API server is implemented.

---

## 3. Dataset and Preprocessing

### 3.1 Datasets in Repository History vs. Latest Deployed Pipeline
1. **Legacy Synthetic DPI Dataset (`ml/preprocessing/feature_utils.py`, `docs/FEATURES.md`):** 5 DPI window features (`packet_count`, `byte_count`, `syn_ratio`, `asym_flow_ratio`, `src_ip_entropy`). Declared incompatible and sanity-check-only in `model_comparison_report.md` and `artifacts/kaggle/stage4_report.md`.
2. **Kaggle SDN DDoS Benchmark (`artifacts/kaggle/`):** 18 OpenFlow features (`artifacts/kaggle/best_model.joblib`, threshold `0.861`, held-out Kaggle `dt` split F1 = `0.893895` in `artifacts/live/live_summary.md`). Failed live Mininet transfer (`F1 = 0.0665` raw across `124,283` rows in `artifacts/live/live_summary.md`) due to 14/18 features exhibiting $>5\times$ median distribution shift (`docs/PHASE_1_5_DECISION.md`).
3. **Latest Mininet IoT Dataset (`data/processed/mininet/`):** Generated from 13 real Mininet/Ryu collection runs (`configs/config.yaml`, `scripts/preprocess_mininet.py`, `data/processed/mininet/dataset_report.md`). Raw per-run CSVs (`data/real_mininet/`) are gitignored; processed splits (`train.csv`, `val.csv`, `test_unseen.csv`) are present locally and verified below.

### 3.2 Scenario-Separated Train / Validation / Unseen Test Split
Ground-truth labels (`0` = benign, `1` = attack) are **not** taken from the collector CSV's placeholder `label` column; `scripts/phase15_common.py:label_frame()` derives labels strictly from each run's `manifest_<run_id>.json` (`attack_start_ts <= timestamp <= attack_stop_ts` and IP matching against `attacker_ips` / `victim_ip` excluding `benign_ips`).

Splits defined in `configs/config.yaml:11-27` and verified against `data/processed/mininet/{train,val,test_unseen}.csv` and `data/processed/mininet/dataset_report.md`:

| Split | Runs Included | Total Rows | Benign (`0`) | Attack (`1`) | Attack Share |
|---|---|---:|---:|---:|---:|
| **Train** | `run_01_sanity`, `run_02_benign_steady`, `run_04_syn_flood_high`, `run_05_syn_flood_mod`, `run_06_udp_flood_high`, `run_07_udp_flood_mod` | **103,990** | 18,600 | 85,390 | 82.11% |
| **Validation** | `run_03_benign_bursty`, `run_12_mixed_multi` | **28,243** | 11,250 | 16,993 | 60.17% |
| **Test (Unseen)** | `run_08_icmp_flood`, `run_09_icmp_smurf`, `run_10_lowrate_pulsing`, `run_11_lowrate_slowloris`, `sanity_benign` | **54,666** | 27,670 | 26,996 | 49.38% |
| **Full Dataset** | All **13** Mininet scenarios | **186,899** | **57,520** | **129,379** | **69.22%** |

#### Per-Scenario Distribution (`data/processed/mininet/dataset_report.md`)

| Run ID | Attack Type | Split | Total Rows | Benign | Attack | Attack % |
|:---|:---|:---:|---:|---:|---:|---:|
| `run_01_sanity` | `none` | `train` | 2,444 | 2,444 | 0 | 0.00% |
| `run_02_benign_steady` | `none` | `train` | 5,410 | 5,410 | 0 | 0.00% |
| `run_04_syn_flood_high` | `syn` | `train` | 39,697 | 2,729 | 36,968 | 93.13% |
| `run_05_syn_flood_mod` | `syn` | `train` | 26,697 | 2,735 | 23,962 | 89.76% |
| `run_06_udp_flood_high` | `udp` | `train` | 10,844 | 2,545 | 8,299 | 76.53% |
| `run_07_udp_flood_mod` | `udp` | `train` | 18,898 | 2,737 | 16,161 | 85.52% |
| `run_03_benign_bursty` | `none` | `val` | 8,407 | 8,407 | 0 | 0.00% |
| `run_12_mixed_multi` | `mixed` | `val` | 19,836 | 2,843 | 16,993 | 85.67% |
| `run_08_icmp_flood` | `icmp` | `test_unseen` | 5,727 | 5,703 | 24 | 0.42% |
| `run_09_icmp_smurf` | `icmp_spoof` | `test_unseen` | 5,842 | 5,818 | 24 | 0.41% |
| `run_10_lowrate_pulsing` | `lowrate` | `test_unseen` | 12,798 | 3,273 | 9,525 | 74.43% |
| `run_11_lowrate_slowloris` | `slowloris` | `test_unseen` | 27,889 | 10,466 | 17,423 | 62.47% |
| `sanity_benign` | `none` | `test_unseen` | 2,410 | 2,410 | 0 | 0.00% |

*Note on Class Balance:* `run_08_icmp_flood` and `run_09_icmp_smurf` contain only `24` positive attack rows each (`0.42%` and `0.41%`), making per-run F1 sensitive to single-flow errors.

### 3.3 All 18 OpenFlow Features & Exact Ordering
Defined identically in `configs/feature_schema_kaggle.json`, `controller/ryu_apps/stats_collector.py:KAGGLE_FEATURE_COLUMNS` (lines 31–50), and `artifacts/models/best_model_mininet_meta.json`:

| Index | Feature Name | Schema Type | Runtime Computation (`controller/ryu_apps/stats_collector.py`) |
|---:|---|---|---|
| 0 | `pktcount` | `int` | `flow.packet_count` (per non-table-miss flow) |
| 1 | `bytecount` | `int` | `flow.byte_count` |
| 2 | `dur` | `int` | `flow.duration_sec` |
| 3 | `dur_nsec` | `int` | `flow.duration_nsec` |
| 4 | `tot_dur` | `float` | `float(dur * 1_000_000_000 + dur_nsec)` (nanoseconds) |
| 5 | `flows` | `int` | Count of active switch flows with `priority > 0` (`n_flows`) |
| 6 | `packetins` | `int` | Windowed PacketIn count since previous poll (`get_and_reset_packetins()`) |
| 7 | `pktperflow` | `int` | `int(packet_count / max(1, n_flows))` |
| 8 | `byteperflow` | `int` | `int(byte_count / max(1, n_flows))` |
| 9 | `pktrate` | `int` | `int(max(0, packet_count - prev_pkt_count) / max(0.001, now - prev_ts))` (`0` on first observation) |
| 10 | `Pairflow` | `int` | `1` if reverse 5-tuple `(dst, src, tp_dst, tp_src, proto)` exists in same poll; `0` otherwise (`compute_pairflow()`) |
| 11 | `Protocol` | `string` | `ICMP -> 0`, `TCP -> 1`, `UDP -> 2`, `OTHER -> -1` (`scripts/preprocess_kaggle.py`, `controller/ddos_detector.py:PROTOCOL_MAP`) |
| 12 | `port_no` | `int` | Ingress switch port `match.in_port` (defaults to `1`) |
| 13 | `tx_bytes` | `int` | Cached `PortStats` `tx_bytes` for `(dpid, in_port)` (`0` if cache miss) |
| 14 | `rx_bytes` | `int` | Cached `PortStats` `rx_bytes` for `(dpid, in_port)` (`0` if cache miss) |
| 15 | `tx_kbps` | `int` | `int((delta_tx * 8) / (delta_t * 1000))` (`""` on cache miss -> `0.0` at preprocessing/inference) |
| 16 | `rx_kbps` | `float` | `round((delta_rx * 8) / (delta_t * 1000), 2)` (`""` on cache miss -> `0.0`) |
| 17 | `tot_kbps` | `float` | `round(float(tx_kbps) + rx_kbps, 2)` (`""` on cache miss -> `0.0`) |

### 3.4 Preprocessing Details & Discrepancy Note
- **Offline Mininet Preprocessing (`scripts/preprocess_mininet.py` + `scripts/preprocess_kaggle.py:preprocess_frame`):** Maps `Protocol` (`ICMP=0, TCP=1, UDP=2`, unknown -> `-1`), coerces numeric columns, fills missing values with `0`, preserves `tot_dur` in nanoseconds.
- **No Scaler / No `sklearn.pipeline.Pipeline` in Mininet Training:** `scripts/train_and_evaluate_mininet.py:75-113` converts `train_df[features].astype(float).values` directly into raw NumPy arrays and fits `LGBMClassifier` and `RandomForestClassifier` without any scaler or `sklearn.pipeline.Pipeline`. (This contradicts `README.md` line 218, which asserts *"strict sklearn Pipeline usage"*.)

---

## 4. LightGBM Model

### 4.1 Model Configuration & Deployment Artifact
- **Training Script:** `scripts/train_and_evaluate_mininet.py` (uses `configs/config.yaml:29-39`).
- **LightGBM Hyperparameters (`configs/config.yaml:30-35`, `scripts/train_and_evaluate_mininet.py:92-99`):**
  - `n_estimators = 100`
  - `learning_rate = 0.05`
  - `max_depth = 8`
  - `num_leaves = 31`
  - `random_state = 42`
  - `verbose = -1`
- **Classification Threshold:** `0.5` (`artifacts/models/best_model_mininet_meta.json:23`, `scripts/train_and_evaluate_mininet.py:123,203`).
- **Deployed Ryu Model File:** `artifacts/models/best_model_mininet.joblib` (loaded first by `controller/ddos_detector.py:256`; `345,636` bytes on disk / `337.29 KB` reported for `lightgbm.joblib` in `mininet_evaluation_summary.json`; MD5 `6cb70f763471d08d2ae2097e417f56e8`, identical to `artifacts/mininet/best_model_mininet.joblib`; metadata in `artifacts/models/best_model_mininet_meta.json`, created `2026-12-04T17:38:54Z`).
- **Champion Selection Rule (`scripts/train_and_evaluate_mininet.py:185-189`):** Defaults to `LightGBM`, switching to `Random Forest` only if RF's `full_live_metrics["f1"] > LightGBM full_live_metrics["f1"]` and `RF fpr <= 0.02`. Thus selection used `full_live_metrics` (`0.9914` vs `0.9912`), even though the inline comment on line 184 mentions `Test Unseen` first.

### 4.2 Confusion Matrices & Aggregate Metrics (`artifacts/mininet/mininet_evaluation_summary.json`)
Training-split-only (`train.csv`) metrics are **not** computed or saved in `mininet_evaluation_summary.json`. Below are all three saved splits for LightGBM and the baseline Random Forest (`n_estimators=100, max_depth=12, random_state=42`):

| Model | Split | Rows | TP | FP | TN | FN | Accuracy | Precision | Recall | F1 | FPR | FNR | ROC-AUC | PR-AUC |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **LightGBM** | Validation (`val.csv`) | 28,243 | 16,934 | 0 | 11,250 | 59 | 0.9979 | 1.0000 | 0.9965 | 0.9983 | 0.0000 | 0.0035 | 0.9992 | 0.9997 |
| **LightGBM** | Unseen Test (`test_unseen.csv`) | 54,666 | 25,623 | 797 | 26,873 | 1,373 | 0.9603 | 0.9698 | 0.9491 | 0.9594 | 0.0288 | 0.0509 | 0.9752 | 0.9764 |
| **LightGBM** | Full Mininet (`train+val+test`) | 186,899 | 127,947 | 797 | 56,723 | 1,432 | 0.9881 | 0.9938 | 0.9889 | 0.9914 | 0.0139 | 0.0111 | 0.9909 | 0.9961 |
| **Random Forest** | Validation (`val.csv`) | 28,243 | 16,936 | 0 | 11,250 | 57 | 0.9980 | 1.0000 | 0.9966 | 0.9983 | 0.0000 | 0.0034 | 0.9995 | 0.9998 |
| **Random Forest** | Unseen Test (`test_unseen.csv`) | 54,666 | 25,555 | 763 | 26,907 | 1,441 | 0.9597 | 0.9710 | 0.9466 | 0.9587 | 0.0276 | 0.0534 | 0.9873 | 0.9852 |
| **Random Forest** | Full Mininet (`train+val+test`) | 186,899 | 127,881 | 763 | 56,757 | 1,498 | 0.9879 | 0.9941 | 0.9884 | 0.9912 | 0.0133 | 0.0116 | 0.9985 | 0.9993 |

*Note:* Notice `FP = 797` for LightGBM (and `763` for RF) on `Full Mininet` equals `FP` on `Unseen Test` identically (`0` FPs on `Validation` and `Train` combined). Most unseen FPs occur in `run_11_lowrate_slowloris` (`FPR = 0.0754` for LightGBM).

### 4.3 Per-Scenario Breakdown (`artifacts/mininet/mininet_evaluation_summary.json`)

| Scenario / Run ID | Attack Type | Split | LightGBM Prec | LightGBM Rec | LightGBM F1 | LightGBM FPR | RF Prec | RF Rec | RF F1 | RF FPR |
|:---|:---|:---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `run_01_sanity` | `none` | `train` | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| `run_02_benign_steady` | `none` | `train` | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| `run_04_syn_flood_high` | `syn` | `train` | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| `run_05_syn_flood_mod` | `syn` | `train` | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| `run_06_udp_flood_high` | `udp` | `train` | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| `run_07_udp_flood_mod` | `udp` | `train` | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| `run_03_benign_bursty` | `none` | `val` | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| `run_12_mixed_multi` | `mixed` | `val` | 1.0000 | 0.9965 | 0.9983 | 0.0000 | 1.0000 | 0.9966 | 0.9983 | 0.0000 |
| `run_08_icmp_flood` | `icmp` | `test_unseen` | 0.9167 | 0.9167 | 0.9167 | 0.0004 | 1.0000 | 0.8750 | 0.9333 | 0.0000 |
| `run_09_icmp_smurf` | `icmp_spoof` | `test_unseen` | 1.0000 | 0.8333 | 0.9091 | 0.0000 | 1.0000 | 0.3333 | 0.5000 | 0.0000 |
| `run_10_lowrate_pulsing` | `lowrate` | `test_unseen` | 0.9993 | 0.9575 | 0.9780 | 0.0018 | 0.9993 | 0.9517 | 0.9749 | 0.0018 |
| `run_11_lowrate_slowloris` | `slowloris` | `test_unseen` | 0.9543 | 0.9448 | 0.9495 | 0.0754 | 0.9560 | 0.9448 | 0.9504 | 0.0723 |
| `sanity_benign` | `none` | `test_unseen` | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |

### 4.4 Latency, Training Time, Model Size & Feature Importances
- **Single-sample inference latency** (`ml/common/metrics.py:measure_inference_latency`, 50 warmup + 1000 `predict_proba(X[:1])` calls):
  - **LightGBM:** `0.1524 ms` (vs. **Random Forest:** `11.3476 ms`, $74.5\times$ faster).
  - *Important distinction:* `0.1524 ms` is **pure ML inference latency** per single feature row, **not** end-to-end SDN detection latency (which depends on polling interval, ~`0.06–5.53 s` in Track 3).
- **Training time:** LightGBM `0.194 s` vs. Random Forest `1.191 s`.
- **Serialized model size:** LightGBM `337.29 KB` (`345,380` B; champion file `best_model_mininet.joblib` is `345,636` B) vs. Random Forest `725.60 KB` (`743,017` B).
- **Normalized LightGBM Feature Importances (`artifacts/mininet/mininet_evaluation_summary.json:129-148`):**
  `pktcount` (`0.1952`), `flows` (`0.1346`), `bytecount` (`0.0904`), `dur` (`0.0881`), `rx_kbps` (`0.0707`), `dur_nsec` (`0.0700`), `tot_dur` (`0.0541`), `tx_bytes` (`0.0456`), `rx_bytes` (`0.0428`), `Protocol` (`0.0411`), `tot_kbps` (`0.0394`), `tx_kbps` (`0.0354`), `Pairflow` (`0.0340`), `port_no` (`0.0282`), `pktrate` (`0.0180`), `byteperflow` (`0.0065`), `packetins` (`0.0054`), `pktperflow` (`0.0003`).

---

## 5. Fixed, Threshold and Adaptive Monitoring (Track 2)

### 5.1 Monitoring Strategies Implemented in `adaptive_monitoring/ryu_app.py`
All 57 Track 2 experiments were executed by `adaptive_monitoring/run_matrix.py` + `run_experiment.py` against `adaptive_monitoring/ryu_app.py:AdaptiveMonitor` (polling all 6 switches with `OFPPortStatsRequest`, measuring bottleneck utilization on `dpid=2, port_no=2` = `s2-eth2`):

$$\text{util}_k = \min\left(2.0,\; \frac{\max(0, \Delta (\text{rx\_bytes} + \text{tx\_bytes})) \times 8}{\Delta t_{\text{reply}} \times C_{\text{bps}}}\right), \quad C_{\text{bps}} = \max(1000.0,\; C_{\text{Mbps}} \times 10^6)$$

1. **Fixed-Interval Strategies (`fixed_0.5`, `fixed_1`, `fixed_2`):**
   - Constant polling interval $T \in \{0.5\text{ s},\; 1.0\text{ s},\; 2.0\text{ s}\}$.
   - Note: Track 3 v1 (`artifacts/iot_adaptive/`) used `fixed_5` ($5.0\text{ s}$) and `fixed_1`; Track 3 v2 (`artifacts/iot_adaptive_v2/`) and detection-only (`artifacts/iot_adaptive_detection_only/`) updated the slow fixed baseline to `fixed_2` ($2.0\text{ s}$) alongside `fixed_1`, still omitting `fixed_0.5`.
2. **Threshold Strategy with Hysteresis (`threshold`, `ryu_app.py:141-147` & `logic.py:55-70`):**
   - Starts at `initial_interval = 2.0 s` (`below = 0`).
   - If $\text{util} \ge 0.60$: immediately accelerate to `0.5 s` and reset `below = 0`.
   - Else if $\text{util} < 0.50$: increment `below += 1`; relax to `2.0 s` only when `below >= 3` (3 consecutive polls below 50%).
   - Else ($0.50 \le \text{util} < 0.60$): hold `current_interval`, reset `below = 0`.
3. **Adaptive EWMA/Slope Strategy (`adaptive`) — CRITICAL CODE DISCREPANCY:**
   - **What actually ran in Track 2 (`adaptive_monitoring/ryu_app.py:132-152`, specifically lines `135-137` and `148-150`):**
     $$\Delta t = \max(0.001, t_{\text{elapsed}} - t_{\text{last\_poll}})$$
     $$\text{slope}_{\text{raw}} = \frac{|\text{util}_k - \text{util}_{k-1}|}{\Delta t}, \qquad \bar{U}_k = 0.5\,\text{util}_k + 0.5\,\bar{U}_{k-1}$$
     $$S_k = \min\Bigl(1.0,\; 0.5\,\bar{U}_k + 0.25\,\min(1.0, \text{slope}_{\text{raw}}) + 0.25\,\max(0.0, \text{util}_k - \text{util}_{k-1})\Bigr)$$
     $$T_{k+1} = \max\Bigl(0.25,\; \min\bigl(2.0,\; 2.0\,(1.0 - S_k)\bigr)\Bigr)$$
     *(Note that in `ryu_app.py:149`, the third term uses raw un-normalized utilization step $\max(0.0, \text{util}_k - \text{util}_{k-1})$ rather than dividing by $\Delta t$.)*
   - **What `adaptive_monitoring/logic.py:73-96` implements (used by unit tests & Track 3):**
     $$\bar{U}_k = \alpha\,\text{util}_k + (1 - \alpha)\,\bar{U}_{k-1}, \qquad \text{slope}_{\text{ewma}} = \frac{\bar{U}_k - \bar{U}_{k-1}}{\max(0.001, \Delta t)}$$
     $$S_k = \min\Bigl(1.0,\; 0.5\,\bar{U}_k + 0.25\,\min(1.0, |\text{slope}_{\text{ewma}}|) + 0.25\,\min\bigl(1.0, \max(0.0, \text{slope}_{\text{ewma}})\bigr)\Bigr)$$
     $$T_{k+1} = \min\Bigl(T_{\max},\; \max\bigl(T_{\min},\; T_{\max}\,(1.0 - S_k)\bigr)\Bigr)$$

### 5.2 Track 2 Experimental Design (57 Reported Experiments + 1 Smoke Run)
- **Duration:** `30 s` per experiment for all 57 reported runs (after Mininet boot/warmup and clock sync).
- **Traffic Patterns (`adaptive_monitoring/run_experiment.py`, UDP `iperf3`, `l=1400 B`):**
  - `stable`: constant $30\%$ capacity ($3\text{ Mbps}$ at $C=10\text{ Mbps}$). No congestion onset (`onset = None`).
  - `burst`: $30\%$ baseline ($3\text{ Mbps}$) for $0\text{–}30\text{ s}$ plus $+70\%$ burst ($7\text{ Mbps}$) starting at $t=10.0\text{ s}$ for `burst_duration = 8 s` (or `4 s` / `12 s` in sweeps), totaling $100\%$ offered load.
  - `ramp`: $20\%$ baseline ($2\text{ Mbps}$), $+40\%$ at $t=10.0\text{ s}$ ($60\%$ warning), $+30\%$ at $t=20.0\text{ s}$ ($90\%$ congestion saturation).
- **Experiment Count:**
  - **45 Baseline Runs:** $5 \text{ strategies} \times 3 \text{ patterns} \times 3 \text{ repetitions}$ (`_rep1`, `_rep2`, `_rep3`), all at $C=10.0\text{ Mbps}$, `burst_duration=8 s`.
  - **12 Parameter Sweep Runs:** $3 \text{ strategies}$ (`fixed_1`, `threshold`, `adaptive`) $\times$ $4 \text{ burst perturbations}$ (`cap5`: $5\text{ Mbps}$, `cap20`: $20\text{ Mbps}$, `bd4`: $4\text{ s}$ burst, `bd12`: $12\text{ s}$ burst), $N=1$ each.
  - **1 Excluded Smoke Directory:** `smoke_burst_adaptive` (`60 s`, excluded by `plot_results.py:55`, retained on disk in `adaptive_monitoring/results/`).
- **Latency & Overhead Definitions (`run_experiment.py`, `ryu_app.py:173-191`):**
  - **Congestion Detection Latency:** `detected_sec - observed_onset_sec`, where `observed_onset_sec` is the first timestamp in `sampler_100ms.csv` (`100 ms` kernel TX byte counter on `/sys/class/net/s2-eth2/statistics/tx_bytes`) with `utilization_100ms >= 0.80`, and `detected_sec` is the first controller sample with `utilization >= 0.80`.
  - **Requests vs. Replies Accounting:** In all 57 runs, `stats_requests - stats_replies == 6` because `ryu_app.py` polls all 6 switches simultaneously (`+6` requests) and writes the final CSV row immediately before the final 6 asynchronous `OFPPortStatsReply` packets are counted.

---

## 6. Multi-Signal Urgency Fusion (Track 3)

### 6.1 Exact Function & File Location
- **Urgency Fusion Function:** `compute_iot_urgency_signal(...)` in `controller/ddos_detector.py:94-149`.
- **Interval Dispatcher:** `choose_iot_poll_interval(...)` in `controller/ddos_detector.py:152-193` (invoking `adaptive_monitoring/logic.py:adaptive_interval`, `threshold_interval`, or `fixed_interval`).
- **Invocation Site:** Called inside `LiveDDoSDetectorApp.flow_stats_reply_handler()` at `controller/ddos_detector.py:768-791`, immediately after `inspect_and_mitigate_flows()` (`line 760`).

### 6.2 Exact Signal Definitions, Normalization & Fusion Formula
Given `rows` (non-table-miss, non-drop-rule flows returned by `StatsFeatureEngine.extract_features_from_flows`), `packetins` (windowed PacketIn count), `n_flows`, and `attacks_in_poll` (`self.total_attacks_detected - attacks_before`), using defaults from `configs/config.yaml:41-49`:
- `ref_capacity_mbps = 10.0`
- `packetin_scale = 50.0`
- `flow_scale = 200.0`
- `ewma_alpha = 0.5`
- `min_interval_sec = 0.25`, `max_interval_sec = 2.0`

1. **Port Utilization (`port_util`):**
   - Scans `tot_kbps` across **all** rows in `rows` (note: `max_kbps` is tracked *before* skipping blocked-IP or idle flows in lines `113-125`):
     $$u_{\text{port}} = \mathrm{clip}_{[0,1]}\!\left(\frac{\max_{r \in \text{rows}} \text{tot\_kbps}(r)}{\max(0.001,\; \text{ref\_capacity\_mbps} \times 1000.0)}\right)$$
   - At `ref_capacity_mbps = 10.0`, the denominator is $10{,}000\text{ kbps}$.
2. **PacketIn "Velocity" (`packetin_stress`):**
   - **Important detail:** Despite being termed velocity in requirements, `controller/ddos_detector.py:145` normalizes the **raw poll-window count** `packetins` (not divided by `elapsed_sec`):
     $$u_{\text{pktin}} = \mathrm{clip}_{[0,1]}\!\left(\frac{\text{packetins}}{\max(1.0,\; \text{packetin\_scale})}\right), \quad \text{packetin\_scale} = 50.0$$
3. **Active Flow Count (`flow_stress`):**
   - Counts `effective_flows` across `rows`, **excluding** any flow where `is_ip_blocked(src_ip)` or `is_ip_blocked(dst_ip)` is `True` and any stale idle flow (`dur > 2.0 and pktrate <= 0.0`). If `rows` is empty, `effective_flows = max(0, int(n_flows))`:
     $$u_{\text{flow}} = \mathrm{clip}_{[0,1]}\!\left(\frac{\text{effective\_flows}}{\max(1.0,\; \text{flow\_scale})}\right), \quad \text{flow\_scale} = 200.0$$
4. **ML Attack Feedback (`attack_boost`):**
   - **Binary trigger, NOT continuous confidence:** Even though `inspect_and_mitigate_flows` computes `prob_attack = model.predict_proba(X)[0, 1]`, continuous confidence is **not** passed to `compute_iot_urgency_signal`. Instead, `controller/ddos_detector.py:147` defines:
     $$u_{\text{ml}} = \begin{cases} 1.0, & \text{if } \text{attacks\_in\_poll} > 0 \\ 0.0, & \text{otherwise} \end{cases}$$
5. **Maximum-Fusion Formula (`controller/ddos_detector.py:148`):**
   - Uses **unweighted maximum fusion** (no per-signal weights):
     $$g_k = \min\!\Bigl(1.0,\; \max\bigl(u_{\text{port}},\; u_{\text{pktin}},\; u_{\text{flow}},\; u_{\text{ml}}\bigr)\Bigr)$$
6. **Mapping Urgency Score to Next Polling Interval (`choose_iot_poll_interval` $\to$ `adaptive_monitoring/logic.py:73-96`):**
   - For `adaptive`: feeds $g_k$ as `utilization` into `logic.adaptive_interval(..., alpha=0.5, a=0.5, b=0.25, c=0.25, min_interval=0.25, max_interval=2.0)`:
     $$\bar{U}_k = 0.5\,g_k + 0.5\,\bar{U}_{k-1} \quad (\text{or } g_0 \text{ at } k=0)$$
     $$d_k = \begin{cases} 0.0, & k = 0 \\ \dfrac{\bar{U}_k - \bar{U}_{k-1}}{\max(0.001, \Delta t)}, & k > 0 \end{cases}$$
     $$S_k = \min\Bigl(1.0,\; 0.5\,\bar{U}_k + 0.25\,\min(1.0, |d_k|) + 0.25\,\min\bigl(1.0, \max(0.0, d_k)\bigr)\Bigr)$$
     $$T_{k+1} = \min\Bigl(2.0,\; \max\bigl(0.25,\; 2.0\,(1.0 - S_k)\bigr)\Bigr)$$
   - For `threshold`: passes $g_k$ into `threshold_interval(g_k, current_interval, below_count, fast_interval=0.5, slow_interval=2.0)`.
   - For `fixed_*`: returns constant $5.0$, $2.0$, $1.0$, or $0.5\text{ s}$ (`fixed_5` in v1 `artifacts/iot_adaptive/`; `fixed_2` and `fixed_1` in `artifacts/iot_adaptive_v2/` and `artifacts/iot_adaptive_detection_only/`).
   - **Polling Interval Bounds:** $T_{\min} = 0.25\text{ s}$, $T_{\max} = 2.0\text{ s}$ for `adaptive` (and `0.5 s`/`2.0 s` for `threshold`; `5.0 s` for historical `fixed_5`).

---

## 7. Integrated DDoS Detection and Mitigation (Track 3)

### 7.1 End-to-End Runtime Workflow (`controller/ddos_detector.py`, `mitigation/flow_rules.py`)
1. `StatsCollectorApp._monitor_loop` polls switch `s1` (`OFPFlowStatsRequest` + `OFPPortStatsRequest`, `2` requests per poll) every `self.poll_sec` seconds (`_before_poll_cycle` synchronizes with `/tmp/iot_adm_config.json`).
2. `flow_stats_reply_handler` (`controller/ddos_detector.py:717`) buffers multipart replies, filters `0 < priority < 65535`, extracts 5-tuple ports via `_extract_flow_ports`, and calls `StatsFeatureEngine.extract_features_from_flows()` to produce 18-feature dictionaries (`KAGGLE_FEATURE_COLUMNS`).
3. `inspect_and_mitigate_flows()` (`lines 536-715`) iterates over each flow row:
   - Skips empty/non-IP flows (`skipped_counts["non_ip"]`, `lines 557-559`) and `PROTECTED_IPS` (`10.0.0.100`, `127.0.0.1`, `0.0.0.0` $\to$ `skipped_counts["protected_ip"]`, `lines 562-564`).
   - Skips flows whose `src_ip` is already in `_ACTIVE_BLOCKS` (`is_ip_blocked(src_ip)` $\to$ `skipped_counts["already_blocked"]`, `lines 567-569`).
   - **Pre-ML Volumetric Guard (`controller/ddos_detector.py:590`):** Skips ML inference if `pktcount < 5 and pktrate < 15 and tot_kbps < 20.0` (`skipped_counts["volumetric_guard"]`).
   - Builds the 18-element float vector via `extract_feature_vector()` and evaluates `self.model.predict_proba(X)[0, 1] >= self.threshold` (`0.5`).
   - When `log_flow_predictions=True` (`v2` and `detection_only`), appends `[strategy, attack_scenario, elapsed_sec, src_ip, dst_ip, protocol, src_port, dst_port, ground_truth, prediction_probability, predicted_class]` to `flow_predictions.csv` (`lines 609-635, 708-714`) using `compute_ground_truth_label()` (`gt = 1` iff `attack_scenario != "benign"`, `src_ip == attacker_ip`, and `15.0 <= elapsed_sec <= 35.0`).
4. On detection (`is_attack == True`):
   - **Mitigation-Enabled (`_iot_disable_mitigation=False`):** calls `mitigation/flow_rules.py:install_drop_rule(dp, src_ip, priority=65535, idle_timeout=60, hard_timeout=120)` (`line 681`), installing an OpenFlow 1.3 `OFPFC_ADD` `OFPFlowMod` matching `eth_type=0x0800, ipv4_src=src_ip` with empty `OFPIT_APPLY_ACTIONS` (line-rate drop).
   - **Detection-Only (`_iot_disable_mitigation=True`, `--disable-mitigation`):** logs `[ALERT][DETECTION-ONLY]` once per IP (`lines 641-666`) with `mitigated=False`, **without** calling `install_drop_rule()` or adding to `_ACTIVE_BLOCKS`, so all eligible flows continue being evaluated on every poll.
5. `packet_in_handler` (`controller/ddos_detector.py:502-521`) also drops any subsequent `PacketIn` from an `is_ip_blocked(ip_hdr.src)` source before forwarding.
6. `flow_stats_reply_handler` (`lines 768-791`) then runs `compute_iot_urgency_signal()` and `choose_iot_poll_interval()` to update `self.poll_sec`, and writes `controller_samples.csv` and `controller_summary.json` (`lines 800-844`).

### 7.2 Track 3 Experimental Suites (`scripts/run_iot_adaptive_eval.py`, Kept Strictly Separate)
All three Track 3 evaluation directories use the same `IoTTopology` (1 switch `s1`, 10 hosts), `40 s` duration, `15.0..35.0 s` attack injection window (`1,000 pps` `hping3`: `syn` from `10.0.0.11`, `udp` from `10.0.0.12`, `icmp` from `10.0.0.13` targeting `10.0.0.100`, plus `benign`), same LightGBM model (`artifacts/models/best_model_mininet.joblib`, 18 `KAGGLE_FEATURE_COLUMNS`, threshold `0.500`), same legitimate background streams (`h_sensor1`–`h_sensor3` `96K` + `h_camera1` `1M` TCP `iperf3` + `1 Hz` `ping`, despite `iot_adaptive_summary.md` labeling the throughput column *"Sensor UDP (kbps)"*), and $N=1$ repetition per cell across `16` configurations:

| Artifact Directory | Strategies Compared (`4 × 4 = 16` runs) | Mitigation (`DROP`) | Per-Flow ML CSV (`flow_predictions.csv`) | Purpose & Separation |
|:---|:---|:---:|:---:|:---|
| `artifacts/iot_adaptive/` (**v1 Baseline**) | `fixed_5`, `fixed_1`, `threshold`, `adaptive` | Enabled (`ON`) | No | Original 16-run operational benchmark preserved verbatim (including `Evaluations/03_IoT_Adaptive_Defense/`). |
| `artifacts/iot_adaptive_v2/` (**v2 Mitigation-Enabled**) | `fixed_2`, `fixed_1`, `threshold`, `adaptive` | Enabled (`ON`) | Yes (`796–1,600` obs/strategy) | Re-evaluation replacing `fixed_5` with `fixed_2` and adding `flow_predictions.csv` + skip accounting. |
| `artifacts/iot_adaptive_detection_only/` (**Detection-Only**) | `fixed_2`, `fixed_1`, `threshold`, `adaptive` | Disabled (`--disable-mitigation`) | Yes (`37,336–188,243` obs/strategy) | Evaluates LightGBM classification across every eligible flow without early `DROP` rules terminating subsequent samples. |

### 7.3 Explicit Integration Verification (Questions A–F)

| Question | Explicit Answer | Source-Code & Experimental Evidence |
|---|---|---|
| **A. Same LightGBM model, feature set, and threshold used across Fixed, Threshold, and Adaptive?** | **YES** | `LiveDDoSDetectorApp.__init__` (`controller/ddos_detector.py:249-280`) loads `artifacts/models/best_model_mininet.joblib` (`threshold=0.500`), and `extract_feature_vector()` extracts the exact same 18 `KAGGLE_FEATURE_COLUMNS` regardless of `self.monitor_strategy` (`fixed_5`/`fixed_2`, `fixed_1`, `threshold`, `adaptive`). |
| **B. All strategies evaluated on the same topology and identical attack scenarios?** | **YES** (with $N=1$ per cell) | `scripts/run_iot_adaptive_eval.py` loops all 4 strategies $\times$ 4 scenarios (`syn`, `udp`, `icmp`, `benign`) on `IoTTopology()` with identical host IPs, TCP `iperf3`/ICMP `ping` background traffic, and `1,000 pps` `hping3` bursts (`t=15..35s`). |
| **C. Separate Accuracy, Precision, Recall, F1, and FPR available for each strategy?** | **YES in `iot_adaptive_v2/` & `iot_adaptive_detection_only/`; NO in historical `iot_adaptive/`** | Historical v1 (`artifacts/iot_adaptive/`) did not write `flow_predictions.csv`. `scripts/evaluate_iot_classification.py` evaluates `artifacts/iot_adaptive_detection_only/` and `artifacts/iot_adaptive_v2/` separately (`artifacts/track3_final_comparison_report.md`), reporting both unique-flow (max-probability per `(run_id, attack_scenario, 5-tuple)`) and per-observation metrics with 95% Wilson CIs for `fixed_2`, `fixed_1`, `threshold`, and `adaptive`. |
| **D. Is ML prediction confidence connected to the adaptive urgency mechanism?** | **PARTIALLY (Binary Only, NOT Continuous Confidence)** | `inspect_and_mitigate_flows` compares `prob_attack` to `0.500` and increments `total_attacks_detected`. `flow_stats_reply_handler` (`controller/ddos_detector.py:761,768-776`) passes integer `attacks_in_poll` to `compute_iot_urgency_signal()`, which maps `attacks_in_poll > 0` to binary `attack_boost = 1.0` (`0.0` otherwise, `line 147`). Continuous `prob_attack` is **not** passed into urgency fusion. |
| **E. Does the system automatically install DROP rules after ML detection?** | **YES when Mitigation Enabled; NO when `--disable-mitigation` set** | When `_iot_disable_mitigation=False`, `controller/ddos_detector.py:681-687` calls `install_drop_rule(dp, src_ip, priority=65535, idle_timeout=60, hard_timeout=120)` (`12/12` attack runs blocked at `100.0%` attacker loss in both `iot_adaptive/` and `iot_adaptive_v2/`). When `--disable-mitigation` is passed (`iot_adaptive_detection_only/`), `DROP` rules are skipped (`Blocked = DISABLED`, `OVS Dropped Pkts = 0`). |
| **F. Are Track 2 and Track 3 adaptive equations identical or different?** | **DIFFERENT** | **Track 2** (`adaptive_monitoring/ryu_app.py:132-152`) uses 1 signal (`util` on `s2-eth2`), $\text{slope}=|\text{util}-\text{last\_util}|/\Delta t$, and raw positive step $\max(0, \text{util}-\text{last\_util})$. **Track 3** (`controller/ddos_detector.py:94-193` $\to$ `adaptive_monitoring/logic.py:73-96`) uses 4-signal `max(...)` urgency fusion (`port_util`, `packetin_stress`, `flow_stress`, binary `attack_boost`) fed into `logic.adaptive_interval()`, which differentiates EWMA: $(\bar{U}_k - \bar{U}_{k-1})/\Delta t$ for both $|\text{slope}|$ and $\max(0, \text{slope})$. |

---

## 8. Experimental Results

### 8.1 Track 2: All 57 Raw Experimental Runs Verified (`adaptive_monitoring/results/`)
Every number in `adaptive_monitoring/plots/results_summary.md` was verified programmatically against all 57 `manifest.json` and `controller_samples.csv` files (`smoke_burst_adaptive` excluded, matching `plot_results.py:55`).

#### 8.1.1 Track 2 Complete 57-Run Raw Artifact Table

| Run ID | Strategy | Pattern | Cap (Mbps) | Burst (s) | Polls | Req | Rep | Total Msgs | CPU (s) | Det. Lat. (s) | iPerf Thr. (Mbps) | Bottleneck Thr. (Mbps) | Ping RTT (ms) | iPerf / Ping Loss |
|:---|:---|:---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `stable_fixed_0.5_rep1` | `fixed_0.5` | `stable` | 10.0 | 8 | 51 | 306 | 300 | 606 | 0.1989 | N/A | 2.9081 | 3.0047 | 21.802 | 0.0% / 0.0% |
| `stable_fixed_0.5_rep2` | `fixed_0.5` | `stable` | 10.0 | 8 | 51 | 306 | 300 | 606 | 0.2000 | N/A | 2.9081 | 3.0050 | 21.539 | 0.0% / 0.0% |
| `stable_fixed_0.5_rep3` | `fixed_0.5` | `stable` | 10.0 | 8 | 51 | 306 | 300 | 606 | 0.2018 | N/A | 2.9081 | 3.0019 | 21.556 | 0.0% / 0.0% |
| `stable_fixed_1_rep1` | `fixed_1` | `stable` | 10.0 | 8 | 29 | 174 | 168 | 342 | 0.1460 | N/A | 2.9081 | 3.0025 | 21.240 | 0.0% / 0.0% |
| `stable_fixed_1_rep2` | `fixed_1` | `stable` | 10.0 | 8 | 29 | 174 | 168 | 342 | 0.1436 | N/A | 2.9081 | 3.0040 | 21.476 | 0.0% / 0.0% |
| `stable_fixed_1_rep3` | `fixed_1` | `stable` | 10.0 | 8 | 29 | 174 | 168 | 342 | 0.1438 | N/A | 2.9081 | 3.0045 | 21.592 | 0.0% / 0.0% |
| `stable_fixed_2_rep1` | `fixed_2` | `stable` | 10.0 | 8 | 14 | 84 | 78 | 162 | 0.1021 | N/A | 2.9081 | 3.0032 | 21.817 | 0.0% / 0.0% |
| `stable_fixed_2_rep2` | `fixed_2` | `stable` | 10.0 | 8 | 14 | 84 | 78 | 162 | 0.1013 | N/A | 2.9081 | 3.0020 | 21.408 | 0.0% / 0.0% |
| `stable_fixed_2_rep3` | `fixed_2` | `stable` | 10.0 | 8 | 14 | 84 | 78 | 162 | 0.1017 | N/A | 2.9081 | 3.0009 | 21.667 | 0.0% / 0.0% |
| `stable_threshold_rep1` | `threshold` | `stable` | 10.0 | 8 | 14 | 84 | 78 | 162 | 0.0989 | N/A | 2.9081 | 3.0033 | 21.646 | 0.0% / 0.0% |
| `stable_threshold_rep2` | `threshold` | `stable` | 10.0 | 8 | 14 | 84 | 78 | 162 | 0.0994 | N/A | 2.9081 | 3.0060 | 21.501 | 0.0% / 0.0% |
| `stable_threshold_rep3` | `threshold` | `stable` | 10.0 | 8 | 14 | 84 | 78 | 162 | 0.1000 | N/A | 2.9081 | 3.0042 | 21.557 | 0.0% / 0.0% |
| `stable_adaptive_rep1` | `adaptive` | `stable` | 10.0 | 8 | 16 | 96 | 90 | 186 | 0.1072 | N/A | 2.9081 | 3.0008 | 21.948 | 0.0% / 0.0% |
| `stable_adaptive_rep2` | `adaptive` | `stable` | 10.0 | 8 | 16 | 96 | 90 | 186 | 0.1062 | N/A | 2.9081 | 3.0060 | 21.677 | 0.0% / 0.0% |
| `stable_adaptive_rep3` | `adaptive` | `stable` | 10.0 | 8 | 16 | 96 | 90 | 186 | 0.1068 | N/A | 2.9081 | 3.0010 | 21.691 | 0.0% / 0.0% |
| `burst_fixed_0.5_rep1` | `fixed_0.5` | `burst` | 10.0 | 8 | 51 | 306 | 300 | 606 | 0.1982 | 1.051 | 4.7759 | 4.9438 | 21.493 | 0.0% / 0.0% |
| `burst_fixed_0.5_rep2` | `fixed_0.5` | `burst` | 10.0 | 8 | 51 | 306 | 300 | 606 | 0.1939 | 1.114 | 4.7759 | 4.9391 | 22.097 | 0.0% / 0.0% |
| `burst_fixed_0.5_rep3` | `fixed_0.5` | `burst` | 10.0 | 8 | 51 | 306 | 300 | 606 | 0.2017 | 1.036 | 4.7759 | 4.9401 | 21.552 | 0.0% / 0.0% |
| `burst_fixed_1_rep1` | `fixed_1` | `burst` | 10.0 | 8 | 29 | 174 | 168 | 342 | 0.1415 | 2.250 | 4.7759 | 4.9409 | 21.668 | 0.0% / 0.0% |
| `burst_fixed_1_rep2` | `fixed_1` | `burst` | 10.0 | 8 | 29 | 174 | 168 | 342 | 0.1457 | 2.331 | 4.7759 | 4.9337 | 21.973 | 0.0% / 0.0% |
| `burst_fixed_1_rep3` | `fixed_1` | `burst` | 10.0 | 8 | 29 | 174 | 168 | 342 | 0.1418 | 2.261 | 4.7759 | 4.9424 | 21.717 | 0.0% / 0.0% |
| `burst_fixed_2_rep1` | `fixed_2` | `burst` | 10.0 | 8 | 14 | 84 | 78 | 162 | 0.0991 | 4.415 | 4.7759 | 4.9350 | 21.666 | 0.0% / 0.0% |
| `burst_fixed_2_rep2` | `fixed_2` | `burst` | 10.0 | 8 | 14 | 84 | 78 | 162 | 0.1004 | 4.413 | 4.7759 | 4.9373 | 21.727 | 0.0% / 0.0% |
| `burst_fixed_2_rep3` | `fixed_2` | `burst` | 10.0 | 8 | 14 | 84 | 78 | 162 | 0.0991 | 4.356 | 4.7759 | 4.9409 | 21.364 | 0.0% / 0.0% |
| `burst_threshold_rep1` | `threshold` | `burst` | 10.0 | 8 | 22 | 132 | 126 | 258 | 0.1077 | 4.423 | 4.7759 | 4.9406 | 22.298 | 0.0% / 0.0% |
| `burst_threshold_rep2` | `threshold` | `burst` | 10.0 | 8 | 22 | 132 | 126 | 258 | 0.1236 | 4.350 | 4.7759 | 4.9351 | 21.677 | 0.0% / 0.0% |
| `burst_threshold_rep3` | `threshold` | `burst` | 10.0 | 8 | 22 | 132 | 126 | 258 | 0.1177 | 4.311 | 4.7759 | 4.9366 | 21.586 | 0.0% / 0.0% |
| `burst_adaptive_rep1` | `adaptive` | `burst` | 10.0 | 8 | 20 | 120 | 114 | 234 | 0.1191 | 3.078 | 4.7759 | 4.9385 | 22.533 | 0.0% / 0.0% |
| `burst_adaptive_rep2` | `adaptive` | `burst` | 10.0 | 8 | 20 | 120 | 114 | 234 | 0.1212 | 3.093 | 4.7759 | 4.9421 | 21.805 | 0.0% / 0.0% |
| `burst_adaptive_rep3` | `adaptive` | `burst` | 10.0 | 8 | 20 | 120 | 114 | 234 | 0.1186 | 3.035 | 4.7759 | 4.9386 | 21.572 | 0.0% / 0.0% |
| `ramp_fixed_0.5_rep1` | `fixed_0.5` | `ramp` | 10.0 | 8 | 51 | 306 | 300 | 606 | 0.1996 | 1.408 | 5.1310 | 5.3152 | 22.043 | 0.0% / 0.0% |
| `ramp_fixed_0.5_rep2` | `fixed_0.5` | `ramp` | 10.0 | 8 | 51 | 306 | 300 | 606 | 0.2025 | 1.369 | 5.1310 | 5.3250 | 21.243 | 0.0% / 0.0% |
| `ramp_fixed_0.5_rep3` | `fixed_0.5` | `ramp` | 10.0 | 8 | 51 | 306 | 300 | 606 | 0.2003 | 1.342 | 5.1310 | 5.3184 | 21.215 | 0.0% / 0.0% |
| `ramp_fixed_1_rep1` | `fixed_1` | `ramp` | 10.0 | 8 | 29 | 174 | 168 | 342 | 0.1444 | 1.848 | 5.1310 | 5.3183 | 22.130 | 0.0% / 0.0% |
| `ramp_fixed_1_rep2` | `fixed_1` | `ramp` | 10.0 | 8 | 29 | 174 | 168 | 342 | 0.1447 | 1.789 | 5.1310 | 5.3209 | 21.137 | 0.0% / 0.0% |
| `ramp_fixed_1_rep3` | `fixed_1` | `ramp` | 10.0 | 8 | 29 | 174 | 168 | 342 | 0.1472 | 1.790 | 5.1310 | 5.3227 | 21.109 | 0.0% / 0.0% |
| `ramp_fixed_2_rep1` | `fixed_2` | `ramp` | 10.0 | 8 | 14 | 84 | 78 | 162 | 0.1004 | 4.941 | 5.1310 | 5.3224 | 21.383 | 0.0% / 0.0% |
| `ramp_fixed_2_rep2` | `fixed_2` | `ramp` | 10.0 | 8 | 14 | 84 | 78 | 162 | 0.1038 | 4.874 | 5.1310 | 5.3195 | 21.270 | 0.0% / 0.0% |
| `ramp_fixed_2_rep3` | `fixed_2` | `ramp` | 10.0 | 8 | 14 | 84 | 78 | 162 | 0.1003 | 4.908 | 5.1310 | 5.3208 | 21.300 | 0.0% / 0.0% |
| `ramp_threshold_rep1` | `threshold` | `ramp` | 10.0 | 8 | 34 | 204 | 198 | 402 | 0.1560 | 0.952 | 5.1310 | 5.3172 | 21.430 | 0.0% / 0.0% |
| `ramp_threshold_rep2` | `threshold` | `ramp` | 10.0 | 8 | 33 | 198 | 192 | 390 | 0.1536 | 1.104 | 5.1310 | 5.3193 | 21.402 | 0.0% / 0.0% |
| `ramp_threshold_rep3` | `threshold` | `ramp` | 10.0 | 8 | 33 | 198 | 192 | 390 | 0.1563 | 1.034 | 5.1310 | 5.3213 | 21.209 | 0.0% / 0.0% |
| `ramp_adaptive_rep1` | `adaptive` | `ramp` | 10.0 | 8 | 19 | 114 | 108 | 222 | 0.1158 | 2.291 | 5.1310 | 5.3143 | 21.372 | 0.0% / 0.0% |
| `ramp_adaptive_rep2` | `adaptive` | `ramp` | 10.0 | 8 | 19 | 114 | 108 | 222 | 0.1162 | 2.448 | 5.1310 | 5.3240 | 21.024 | 0.0% / 0.0% |
| `ramp_adaptive_rep3` | `adaptive` | `ramp` | 10.0 | 8 | 19 | 114 | 108 | 222 | 0.1152 | 2.353 | 5.1310 | 5.3259 | 21.225 | 0.0% / 0.0% |
| `burst_fixed_1_cap5` | `fixed_1` | `burst` | 5.0 | 8 | 29 | 174 | 168 | 342 | 0.1417 | 2.385 | 2.3852 | 2.4725 | 21.988 | 0.0% / 0.0% |
| `burst_threshold_cap5` | `threshold` | `burst` | 5.0 | 8 | 21 | 126 | 120 | 246 | 0.1177 | 4.469 | 2.3852 | 2.4660 | 22.284 | 0.0% / 0.0% |
| `burst_adaptive_cap5` | `adaptive` | `burst` | 5.0 | 8 | 19 | 114 | 108 | 222 | 0.1135 | 4.170 | 2.3852 | 2.4700 | 21.746 | 0.0% / 0.0% |
| `burst_fixed_1_cap20` | `fixed_1` | `burst` | 20.0 | 8 | 29 | 174 | 168 | 342 | 0.1394 | 2.375 | 9.5351 | 9.8875 | 21.212 | 0.0% / 0.0% |
| `burst_threshold_cap20` | `threshold` | `burst` | 20.0 | 8 | 22 | 132 | 126 | 258 | 0.1177 | 4.422 | 9.5351 | 9.8869 | 21.141 | 0.0% / 0.0% |
| `burst_adaptive_cap20` | `adaptive` | `burst` | 20.0 | 8 | 19 | 114 | 108 | 222 | 0.1128 | 3.012 | 9.5351 | 9.8839 | 21.115 | 0.0% / 0.0% |
| `burst_fixed_1_bd4` | `fixed_1` | `burst` | 10.0 | 4 | 29 | 174 | 168 | 342 | 0.1425 | 2.328 | 3.8420 | 3.9664 | 21.460 | 0.0% / 0.0% |
| `burst_threshold_bd4` | `threshold` | `burst` | 10.0 | 4 | 17 | 102 | 96 | 198 | 0.1082 | 4.418 | 3.8420 | 3.9757 | 21.521 | 0.0% / 0.0% |
| `burst_adaptive_bd4` | `adaptive` | `burst` | 10.0 | 4 | 18 | 108 | 102 | 210 | 0.1106 | 3.018 | 3.8420 | 3.9743 | 21.478 | 0.0% / 0.0% |
| `burst_fixed_1_bd12` | `fixed_1` | `burst` | 10.0 | 12 | 29 | 174 | 168 | 342 | 0.1433 | 2.364 | 5.7043 | 5.9106 | 21.870 | 0.0% / 0.0% |
| `burst_threshold_bd12` | `threshold` | `burst` | 10.0 | 12 | 26 | 156 | 150 | 306 | 0.1271 | 4.415 | 5.7043 | 5.9090 | 21.854 | 0.0% / 0.0% |
| `burst_adaptive_bd12` | `adaptive` | `burst` | 10.0 | 12 | 21 | 126 | 120 | 246 | 0.1203 | 2.998 | 5.7043 | 5.9065 | 21.952 | 0.0% / 0.0% |

*Excluded run on disk:* `smoke_burst_adaptive` (`60 s`, `polls=39`, `req=234`, `rep=228`, `tot=462`, `cpu=0.9234 s`, `lat=6.834 s`, `rtt=58.572 ms`).

### 8.2 Track 3 Historical Baseline (`artifacts/iot_adaptive/`, `fixed_5` vs `fixed_1` vs `threshold` vs `adaptive`)
All 16 runs verified identically across `manifest.json`, `controller_summary.json`, `controller_samples.csv`, and `artifacts/iot_adaptive/iot_adaptive_summary.md` ($N=1$ per cell, `40 s` duration, `t=15..35s` attack). Kept separate from `artifacts/iot_adaptive_v2/` and `artifacts/iot_adaptive_detection_only/`:

| Run ID | Strategy | Attack | Polls | Avg Poll (s) | Req | Rep | Total Msgs | CPU (s) | Detect Lat. (s) | DROP Install (ms) | Blocked | Attacker Loss | OVS Dropped Pkts (Bytes) | Sensor RTT (ms) | Sensor Ping Loss | Sensor iPerf (kbps) | TP / FP (Blocked IPs) |
|:---|:---|:---|---:|---:|---:|---:|---:|---:|---:|---:| :---:|---:|---:|---:|---:|---:|:---|
| `syn_fixed_5` | `fixed_5` | `syn` | 9 | 5.00 | 18 | 17 | 35 | 3.8717 | 5.531 | 0.0789 | YES | 100.0% | 15,315 (900,602) | 12.378 | 0.0% | 99.4 | `1 / 3` (`10.0.0.5`, `.2`, `.3`) |
| `syn_fixed_1` | `fixed_1` | `syn` | 41 | 1.00 | 82 | 81 | 163 | 3.2976 | 1.265 | 0.1626 | YES | 100.0% | 18,773 (1,013,742) | 12.505 | 0.0% | 99.5 | `1 / 0` |
| `syn_threshold` | `threshold` | `syn` | 23 | 1.80 | 46 | 45 | 91 | 2.2571 | 1.234 | 0.1865 | YES | 100.0% | 18,676 (1,008,504) | 12.384 | 0.0% | 99.4 | `1 / 0` |
| `syn_adaptive` | `adaptive` | `syn` | 23 | 1.79 | 46 | 45 | 91 | 2.9218 | 1.896 | 0.2834 | YES | 100.0% | 18,057 (975,078) | 12.408 | 0.0% | 99.4 | `1 / 0` |
| `udp_fixed_5` | `fixed_5` | `udp` | 9 | 5.00 | 18 | 17 | 35 | 3.3146 | 5.376 | 0.1810 | YES | 100.0% | 15,343 (644,406) | 12.355 | 0.0% | 99.4 | `1 / 0` |
| `udp_fixed_1` | `fixed_1` | `udp` | 41 | 1.00 | 82 | 81 | 163 | 2.4354 | 1.049 | 0.2186 | YES | 100.0% | 19,103 (802,326) | 12.390 | 0.0% | 99.4 | `1 / 0` |
| `udp_threshold` | `threshold` | `udp` | 23 | 1.80 | 46 | 45 | 91 | 1.7448 | 1.199 | 0.2392 | YES | 100.0% | 18,595 (780,990) | 12.327 | 0.0% | 99.4 | `1 / 0` |
| `udp_adaptive` | `adaptive` | `udp` | 23 | 1.78 | 46 | 45 | 91 | 2.3145 | 1.940 | 0.2313 | YES | 100.0% | 18,190 (789,820) | 12.353 | 0.0% | 99.4 | `1 / 1` (`10.0.0.5`) |
| `icmp_fixed_5` | `fixed_5` | `icmp` | 9 | 5.00 | 18 | 17 | 35 | 0.2098 | 0.061 | 0.4274 | YES | 100.0% | 19,370 (813,540) | 12.448 | 0.0% | 99.4 | `1 / 0` |
| `icmp_fixed_1` | `fixed_1` | `icmp` | 41 | 1.00 | 82 | 81 | 163 | 0.7753 | 0.130 | 0.5726 | YES | 100.0% | 19,293 (810,306) | 12.363 | 0.0% | 99.4 | `1 / 0` |
| `icmp_threshold` | `threshold` | `icmp` | 23 | 1.80 | 46 | 45 | 91 | 0.4850 | 1.086 | 0.7029 | YES | 100.0% | 18,488 (776,496) | 12.384 | 0.0% | 99.4 | `1 / 0` |
| `icmp_adaptive` | `adaptive` | `icmp` | 23 | 1.80 | 46 | 45 | 91 | 0.4814 | 1.829 | 1.0677 | YES | 100.0% | 18,606 (781,452) | 12.404 | 0.0% | 99.4 | `1 / 0` |
| `benign_fixed_5` | `fixed_5` | `benign` | 8 | 5.00 | 16 | 15 | 31 | 0.1660 | N/A | N/A | N/A | N/A | 0 (0) | 12.386 | 0.0% | 99.4 | `0 / 0` |
| `benign_fixed_1` | `fixed_1` | `benign` | 40 | 1.00 | 80 | 79 | 159 | 0.7311 | N/A | N/A | N/A | N/A | 0 (0) | 12.462 | 0.0% | 99.5 | `0 / 0` |
| `benign_threshold` | `threshold` | `benign` | 20 | 2.00 | 40 | 39 | 79 | 0.3789 | N/A | N/A | N/A | N/A | 0 (0) | 12.427 | 0.0% | 99.5 | `0 / 0` |
| `benign_adaptive` | `adaptive` | `benign` | 22 | 1.85 | 44 | 43 | 87 | 0.4264 | N/A | N/A | N/A | N/A | 0 (0) | 12.433 | 0.0% | 99.4 | `0 / 0` |

*Key Observations from Raw Track 3 Telemetry (`artifacts/iot_adaptive/*/controller_samples.csv` & `controller_summary.json`):*
- **Blocking Success:** `12/12` attack runs blocked the true attacker IP (`100.0%` attacker ping loss).
- **Mitigation Latency vs. Detection Latency:** `DROP` rule installation (`install_drop_rule()` wall-clock execution) took `0.0789–1.0677 ms` (`mitigation_rule_install_ms`), whereas **time from attack onset to first detection** (`detection_latency_sec`) ranged from `0.061 s` to `5.531 s` depending on polling phase and interval.
- **Why `syn_adaptive`, `udp_adaptive`, `icmp_adaptive` all produced `91` total messages (same as `threshold`):** Once LightGBM detects and installs the `DROP` rule at `t ~ 16.9 s`, `compute_iot_urgency_signal()` ignores blocked-IP and stale flows and `attacks_in_poll` returns to `0`, so the polling interval immediately relaxes from `1.22 s` back toward `1.75–1.89 s` (`avg_poll = 1.78–1.80 s`), yielding 23 polls ($46+45=91$ messages)—a **44.2% reduction** vs. `fixed_1` (`163` messages).

### 8.3 Track 3 Mitigation-Enabled Re-Evaluation (`artifacts/iot_adaptive_v2/`, `fixed_2` vs `fixed_1` vs `threshold` vs `adaptive`)
This suite re-ran the 16-configuration Track 3 mitigation matrix (`DROP` enabled, LightGBM threshold `0.500`), replacing `fixed_5` with `fixed_2` and recording per-evaluation predictions in `flow_predictions.csv`.

#### 8.3.1 Operational & Mitigation Telemetry (`artifacts/iot_adaptive_v2/iot_adaptive_summary.md`)

| Run ID | Strategy | Attack | Total Msgs | Avg Poll (s) | Detect Latency (s) | DROP Install (ms) | Blocked | Attacker Loss | OVS Dropped Pkts | Sensor RTT (ms) | Sensor Loss | Sensor iPerf (kbps) | False Positives | CPU (s) |
|:---|:---|:---|---:|---:|---:|---:| :---:|---:|---:|---:|---:|---:|---:|---:|
| `syn_fixed_2` | `fixed_2` | `syn` | 83 | 2.00 | 1.101 | 0.144 | YES | 100.0% | 18,541 | 12.39 | 2.5% | 99.4 | 0 | 1.8474 |
| `syn_fixed_1` | `fixed_1` | `syn` | 163 | 1.00 | 1.208 | 0.145 | YES | 100.0% | 18,892 | 12.39 | 0.0% | 99.4 | 0 | 3.3664 |
| `syn_threshold` | `threshold` | `syn` | 91 | 1.80 | 1.153 | 0.160 | YES | 100.0% | 18,910 | 12.40 | 0.0% | 99.5 | 0 | 2.2358 |
| `syn_adaptive` | `adaptive` | `syn` | 95 | 1.76 | 2.007 | 0.250 | YES | 100.0% | 18,107 | 12.37 | 0.0% | 99.4 | 1 (`10.0.0.5`) | 3.1926 |
| `udp_fixed_2` | `fixed_2` | `udp` | 83 | 2.00 | 1.091 | 0.153 | YES | 100.0% | 18,602 | 12.36 | 0.0% | 99.5 | 0 | 1.5394 |
| `udp_fixed_1` | `fixed_1` | `udp` | 163 | 1.00 | 1.199 | 0.169 | YES | 100.0% | 18,465 | 12.43 | 0.0% | 99.4 | 0 | 2.6065 |
| `udp_threshold` | `threshold` | `udp` | 91 | 1.80 | 1.181 | 0.151 | YES | 100.0% | 17,915 | 12.52 | 0.0% | 99.4 | 0 | 1.7498 |
| `udp_adaptive` | `adaptive` | `udp` | 91 | 1.80 | 1.975 | 0.211 | YES | 100.0% | 16,399 | 12.62 | 0.0% | 99.4 | 0 | 2.3639 |
| `icmp_fixed_2` | `fixed_2` | `icmp` | 83 | 2.00 | 1.073 | 0.550 | YES | 100.0% | 17,253 | 12.62 | 0.0% | 99.5 | 0 | 0.4240 |
| `icmp_fixed_1` | `fixed_1` | `icmp` | 163 | 1.00 | 1.015 | 0.598 | YES | 100.0% | 17,702 | 12.60 | 0.0% | 99.4 | 0 | 0.7523 |
| `icmp_threshold` | `threshold` | `icmp` | 91 | 1.80 | 1.014 | 0.883 | YES | 100.0% | 18,224 | 12.59 | 0.0% | 99.4 | 0 | 0.4829 |
| `icmp_adaptive` | `adaptive` | `icmp` | 91 | 1.78 | 1.865 | 0.964 | YES | 100.0% | 16,690 | 12.63 | 0.0% | 99.4 | 1 (`10.0.0.5`) | 0.3851 |
| `benign_fixed_2` | `fixed_2` | `benign` | 79 | 2.00 | N/A | N/A | N/A | N/A | 0 | 12.53 | 0.0% | 99.3 | 0 | 0.3799 |
| `benign_fixed_1` | `fixed_1` | `benign` | 159 | 1.00 | N/A | N/A | N/A | N/A | 0 | 12.64 | 0.0% | 99.4 | 0 | 0.6586 |
| `benign_threshold` | `threshold` | `benign` | 83 | 2.00 | N/A | N/A | N/A | N/A | 0 | 12.84 | 0.0% | 99.4 | 0 | 0.3990 |
| `benign_adaptive` | `adaptive` | `benign` | 87 | 1.85 | N/A | N/A | N/A | N/A | 0 | 12.74 | 0.0% | 99.4 | 0 | 0.3775 |

#### 8.3.2 Data Validation, Classification Metrics & Guard Skips (`artifacts/iot_adaptive_v2/iot_classification_metrics.json`)
- **Validation Parity:** Across all `16/16` runs in `v2`, `len(flow_predictions.csv) == controller_summary.json["predictions_logged"]` (`obs_matches_controller_summary = True`), confirming `Raw Eval Obs` (`796–1,600`) counts strictly post-guard LightGBM calls. Unique-flow deduplication keys on `(run_id, attack_scenario, src_ip, dst_ip, protocol, src_port, dst_port)` using `max(prediction_probability)` and `max(ground_truth)` across polls so independent scenarios/runs never merge.
- **Why `fixed_1` recorded `FN = 6` (`Recall = 0.3333`) under Active Mitigation:** Verified directly in `flow_predictions.csv`: in `syn_fixed_1` at `elapsed_sec = 15.171 s` (immediately after flood onset `t = 15.0 s`), 5 ephemeral source ports (`1578, 1600, 1608, 1632, 1656`) had initial `prediction_probability = 0.005295 < 0.500`; on the next poll (`16.244 s`), port `1578` scored `0.998801`, triggering `install_drop_rule(10.0.0.11)`, which masked `10.0.0.11` under `already_blocked` before ports `1600, 1608, 1632, 1656` could be re-evaluated (`FN = 4`). Similarly in `udp_fixed_1`, 2 initial ports (`1136, 1168`) scored `0.009839` at `15.194 s` before port `1103` triggered blocking (`0.998801`) at `16.235 s` (`FN = 2`). Note that host-level mitigation still succeeded (`Blocked = YES`, `100.0%` attacker loss, `0.0%` sensor loss).

| View | Strategy | Unique / Obs Count | Benign Flows | TP | FP | TN | FN | Accuracy | Precision | Recall | F1-score | FPR (95% Wilson CI) |
|:---|:---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Unique-Flow** | `fixed_2` | 51 | 48 | 3 | 0 | 48 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 `[0.0000, 0.0741]` |
| **Unique-Flow** | `fixed_1` | 57 | 48 | 3 | 0 | 48 | 6 | 0.8947 | 1.0000 | 0.3333 | 0.5000 | 0.0000 `[0.0000, 0.0741]` |
| **Unique-Flow** | `threshold` | 51 | 48 | 3 | 0 | 48 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 `[0.0000, 0.0741]` |
| **Unique-Flow** | `adaptive` | 51 | 48 | 3 | 2 | 46 | 0 | 0.9608 | 0.6000 | 1.0000 | 0.7500 | 0.0417 `[0.0115, 0.1398]` |
| **Per-Observation** | `fixed_2` | 796 | — | 3 | 0 (`0 post-35s / 0 benign`) | 793 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| **Per-Observation** | `fixed_1` | 1,600 | — | 3 | 0 (`0 post-35s / 0 benign`) | 1,590 | 7 | 0.9956 | 1.0000 | 0.3000 | 0.4615 | 0.0000 |
| **Per-Observation** | `threshold` | 885 | — | 3 | 0 (`0 post-35s / 0 benign`) | 882 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| **Per-Observation** | `adaptive` | 863 | — | 3 | 2 (`0 post-35s / 2 benign`) | 858 | 0 | 0.9977 | 0.6000 | 1.0000 | 0.7500 | 0.0023 |

**Pre-ML Guard Skips (`artifacts/iot_adaptive_v2/`):**

| Strategy | Non-IP | Protected IP | Already Blocked | Volumetric Guard | Total Skipped |
|:---|---:|---:|---:|---:|---:|
| `fixed_2` | 439 | 10,215 | 18,499 | 36 | 29,189 |
| `fixed_1` | 1,015 | 22,110 | 40,500 | 270 | 63,895 |
| `threshold` | 513 | 13,187 | 23,902 | 41 | 37,643 |
| `adaptive` | 295 | 21,522 | 39,112 | 148 | 61,077 |

---

### 8.4 Track 3 Detection-Only Evaluation (`artifacts/iot_adaptive_detection_only/`, `DROP` Disabled)
Verified from `artifacts/iot_adaptive_detection_only/iot_adaptive_summary.md`, `iot_classification_metrics.{md,json}`, and `artifacts/track3_final_comparison_report.md` (`obs_matches_controller_summary = True` across all `16/16` runs; `Blocked = DISABLED`, `OVS Dropped Pkts = 0`). Disabling automatic `DROP` rules keeps all active attacker 5-tuples exposed to repeated polling cycles, yielding `37,336–188,243` LightGBM evaluations per strategy (`3,905–5,632` unique flows).

#### 8.4.1 Operational Telemetry with Mitigation Disabled (`iot_adaptive_detection_only/iot_adaptive_summary.md`)

| Run ID | Strategy | Attack | Total Msgs | Avg Poll (s) | Detect Latency (s) | DROP Install (ms) | Blocked | Attacker Loss | OVS Dropped Pkts | Sensor RTT (ms) | Sensor Loss | Sensor iPerf (kbps) | False Positives | CPU (s) |
|:---|:---|:---|---:|---:|---:|---:| :---:|---:|---:|---:|---:|---:|---:|---:|
| `syn_fixed_2` | `fixed_2` | `syn` | 79 | 2.00 | 1.198 | 0.000 | DISABLED | 0.0% | 0 | 12.34 | 0.0% | 99.4 | 0 | 3.7774 |
| `syn_fixed_1` | `fixed_1` | `syn` | 159 | 1.00 | 1.076 | 0.000 | DISABLED | 0.0% | 0 | 12.33 | 0.0% | 99.4 | 0 | 12.2725 |
| `syn_threshold` | `threshold` | `syn` | 187 | 0.76 | 1.075 | 0.000 | DISABLED | 0.0% | 0 | 12.21 | 0.0% | 99.4 | 3 | 27.0837 |
| `syn_adaptive` | `adaptive` | `syn` | 131 | 1.20 | 1.020 | 0.000 | DISABLED | 0.0% | 0 | 12.20 | 0.0% | 99.4 | 3 | 15.0848 |
| `udp_fixed_2` | `fixed_2` | `udp` | 79 | 2.00 | 1.217 | 0.000 | DISABLED | 0.0% | 0 | 12.31 | 0.0% | 99.4 | 0 | 8.7410 |
| `udp_fixed_1` | `fixed_1` | `udp` | 159 | 1.00 | 1.228 | 0.000 | DISABLED | 0.0% | 0 | 12.36 | 0.0% | 99.4 | 0 | 16.3661 |
| `udp_threshold` | `threshold` | `udp` | 211 | 0.73 | 1.103 | 0.000 | DISABLED | 0.0% | 0 | 12.20 | 0.0% | 99.5 | 0 | 27.2192 |
| `udp_adaptive` | `adaptive` | `udp` | 123 | 1.25 | 1.829 | 0.000 | DISABLED | 0.0% | 0 | 12.29 | 0.0% | 98.9 | 1 | 17.7247 |
| `icmp_fixed_2` | `fixed_2` | `icmp` | 79 | 2.00 | 1.111 | 0.000 | DISABLED | 0.0% | 0 | 12.39 | 0.0% | 99.3 | 0 | 0.4221 |
| `icmp_fixed_1` | `fixed_1` | `icmp` | 159 | 1.00 | 0.122 | 0.000 | DISABLED | 0.0% | 0 | 12.38 | 0.0% | 99.4 | 0 | 0.7518 |
| `icmp_threshold` | `threshold` | `icmp` | 211 | 0.73 | 1.018 | 0.000 | DISABLED | 0.0% | 0 | 12.32 | 0.0% | 99.4 | 0 | 0.9742 |
| `icmp_adaptive` | `adaptive` | `icmp` | 127 | 1.24 | 1.663 | 0.000 | DISABLED | 0.0% | 0 | 12.36 | 0.0% | 99.4 | 0 | 0.6171 |
| `benign_fixed_2` | `fixed_2` | `benign` | 79 | 2.00 | N/A | N/A | DISABLED | N/A | 0 | 12.45 | 0.0% | 99.5 | 0 | 0.3748 |
| `benign_fixed_1` | `fixed_1` | `benign` | 159 | 1.00 | N/A | N/A | DISABLED | N/A | 0 | 12.41 | 0.0% | 99.4 | 0 | 0.6955 |
| `benign_threshold` | `threshold` | `benign` | 79 | 2.00 | N/A | N/A | DISABLED | N/A | 0 | 12.37 | 0.0% | 99.4 | 0 | 0.3768 |
| `benign_adaptive` | `adaptive` | `benign` | 91 | 1.79 | N/A | N/A | DISABLED | N/A | 0 | 12.30 | 0.0% | 99.4 | 1 | 0.4309 |

*(Note: Without active `DROP` mitigation, ongoing attacks sustain high urgency signals, causing `threshold` to stay locked near `0.5 s` [`187–211` msgs, `27.08–27.22 s` CPU on SYN/UDP] while `adaptive` adapts downward to `1.20–1.25 s` average poll [`123–131` msgs, `15.08–17.72 s` CPU].)*

#### 8.4.2 Unique-Flow & Per-Observation Classification Metrics (`artifacts/iot_adaptive_detection_only/`)
In **Unique-Flow** evaluation (`max(prediction_probability)` per `(run_id, attack_scenario, 5-tuple)`), every strategy achieves **`1.0000` Recall**. In **Per-Observation** evaluation across polls, `ground_truth = 1` applies strictly to `15.0 <= elapsed_sec <= 35.0`, so lingering unmitigated attacker OVS entries surviving in the switch flow table after `t = 35.0 s` (`t = 35.1..40.0 s`, due to `idle_timeout >= 20 s`) evaluate as `ground_truth = 0` and inflate raw per-observation `FP`. Below, total `FP` is explicitly decomposed into **Post-35s Attacker Entries** vs. **True Benign Host FPs** (`10.0.0.2`, `10.0.0.3`, `10.0.0.5`):

| View | Strategy | Unique / Obs Count | Benign Flows | TP | FP (Total) | FP Split (Post-35s Attacker / True Benign) | TN | FN | Accuracy | Precision | Recall | F1-score | FPR (95% Wilson CI for Unique) |
|:---|:---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Unique-Flow** | `fixed_2` | 3,905 | 50 | 3,855 | 0 | — | 50 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 `[0.0000, 0.0714]` |
| **Unique-Flow** | `fixed_1` | 4,749 | 50 | 4,699 | 0 | — | 50 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 `[0.0000, 0.0714]` |
| **Unique-Flow** | `threshold` | 5,555 | 48 | 5,507 | 3 | — | 45 | 0 | 0.9995 | 0.9995 | 1.0000 | 0.9997 | 0.0625 `[0.0215, 0.1684]` |
| **Unique-Flow** | `adaptive` | 5,632 | 50 | 5,582 | 5 | — | 45 | 0 | 0.9991 | 0.9991 | 1.0000 | 0.9996 | 0.1000 `[0.0435, 0.2136]` |
| **Per-Observation** | `fixed_2` | 37,336 | — | 34,739 | 1,821 | `1,821 / 0` | 776 | 0 | 0.9512 | 0.9502 | 1.0000 | 0.9745 | 0.7012 |
| **Per-Observation** | `fixed_1` | 94,676 | — | 84,712 | 8,397 | `8,397 / 0` | 1,564 | 3 | 0.9113 | 0.9098 | 1.0000 | 0.9528 | 0.8430 |
| **Per-Observation** | `threshold` | 188,243 | — | 170,662 | 16,020 | `16,011 / 9` | 1,561 | 0 | 0.9149 | 0.9142 | 1.0000 | 0.9552 | 0.9112 |
| **Per-Observation** | `adaptive` | 105,466 | — | 93,994 | 9,894 | `9,884 / 10` | 1,578 | 0 | 0.9062 | 0.9048 | 1.0000 | 0.9500 | 0.8624 |

#### 8.4.3 Pre-ML Guard Skip Audit & Malicious-Flow Analysis (`artifacts/iot_adaptive_detection_only/`)

| Strategy | Scenario (`benign` / `icmp` / `syn` / `udp`) | Non-IP (`GT=0`) | Protected IP (`GT=0`) | Already Blocked | Volumetric Guard | Total Skipped |
|:---|:---|---:|---:|---:|---:|---:|
| `fixed_2` | `benign` / `icmp` / `syn` / `udp` | 79 / 106 / 120 / 99 (**404**) | 208 / 214 / 10,234 / 220 (**10,876**) | **0** | 14 / 11 / 979 / 1,037 (**2,041**) | **13,321** |
| `fixed_1` | `benign` / `icmp` / `syn` / `udp` | 103 / 122 / 268 / 171 (**664**) | 408 / 436 / 37,441 / 433 (**38,718**) | **0** | 17 / 18 / 891 / 127 (**1,053**) | **40,435** |
| `threshold` | `benign` / `icmp` / `syn` / `udp` | 79 / 245 / 204 / 412 (**940**) | 200 / 537 / 87,672 / 533 (**88,942**) | **0** | 11 / 17 / 1,820 / 2,179 (**4,027**) | **93,909** |
| `adaptive` | `benign` / `icmp` / `syn` / `udp` | 43 / 108 / 94 / 135 (**380**) | 222 / 331 / 45,199 / 322 (**46,074**) | **0** | 5 / 12 / 832 / 1,537 (**2,386**) | **48,840** |

- **Guard Attribution Findings (`artifacts/track3_final_comparison_report.md`):**
  1. **`protected_ip`: `0` malicious flows (`GT = 1`) skipped.** `PROTECTED_IPS` (`10.0.0.100`, `127.0.0.1`, `0.0.0.0`) is disjoint from attacker IPs (`10.0.0.11`–`.13`); the elevated `syn` counts (`10,234–87,672`) correspond strictly to victim server (`10.0.0.100`) SYN-ACK reverse reply flows.
  2. **`non_ip`: `0` malicious IPv4 flows (`GT = 1`) skipped.**
  3. **`volumetric_guard` Disclosure:** Because `controller/ddos_detector.py` tracks `volumetric_guard` as an aggregate per-run counter without logging per-skipped-row ground truth, exact `GT = 1` vs. `GT = 0` counts cannot be separated retroactively from saved CSVs. However, comparing `benign`/`icmp` (`5–18` skips/run) against random-port `syn`/`udp` flood runs (`127–2,179` skips/run) reveals `~110–2,160` excess skips per flood run, showing that low-packet-count (`pktcount < 5`, `pktrate < 15`, `tot_kbps < 20.0`) flood entries generated in random-port `syn`/`udp` bursts were filtered before ML inference.
  4. **Benign Sample Size Sufficiency:** With only **`48–50` unique benign 5-tuples** per strategy (`~12` per run, `<1.5%` of total unique flows in detection-only runs), a single false positive shifts FPR by `~0.020`, and 95% Wilson confidence intervals overlap (`[0.0000, 0.0714]` for `0/50` vs. `[0.0215, 0.1684]` for `3/48` vs. `[0.0435, 0.2136]` for `5/50`). The benign sample size is therefore **underpowered for statistically separating strategy FPRs**.

---

## 9. Performance Comparison Tables

### 9.1 Track 2 Aggregated Summary ($N=3$ Repetitions per Cell, Mean $\pm$ Sample SD)
Verified directly from raw `adaptive_monitoring/results/*/manifest.json` and matching `adaptive_monitoring/plots/results_summary.md`:

| Strategy | Pattern | N | Total Messages | Detection Latency (s) | iPerf Throughput (Mbps) | Bottleneck Thr. (Mbps) | Ping RTT (ms) | Loss (%) | Det. Consistency | CPU (s) |
|:---|:---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `fixed_0.5` | `stable` | 3 | $606.0 \pm 0.0$ | N/A | $2.91 \pm 0.00$ | $3.0039 \pm 0.0017$ | $21.63 \pm 0.15$ | 0.00% | N/A | $0.2002 \pm 0.0015$ |
| `fixed_1` | `stable` | 3 | $342.0 \pm 0.0$ | N/A | $2.91 \pm 0.00$ | $3.0037 \pm 0.0010$ | $21.44 \pm 0.18$ | 0.00% | N/A | $0.1445 \pm 0.0013$ |
| `fixed_2` | `stable` | 3 | $162.0 \pm 0.0$ | N/A | $2.91 \pm 0.00$ | $3.0020 \pm 0.0012$ | $21.63 \pm 0.21$ | 0.00% | N/A | $0.1017 \pm 0.0004$ |
| `threshold` | `stable` | 3 | $162.0 \pm 0.0$ | N/A | $2.91 \pm 0.00$ | $3.0045 \pm 0.0014$ | $21.57 \pm 0.07$ | 0.00% | N/A | $0.0994 \pm 0.0005$ |
| `adaptive` | `stable` | 3 | $186.0 \pm 0.0$ | N/A | $2.91 \pm 0.00$ | $3.0026 \pm 0.0029$ | $21.77 \pm 0.15$ | 0.00% | N/A | $0.1067 \pm 0.0005$ |
| `fixed_0.5` | `burst` | 3 | $606.0 \pm 0.0$ | $1.07 \pm 0.04$ | $4.78 \pm 0.00$ | $4.9410 \pm 0.0025$ | $21.71 \pm 0.33$ | 0.00% | 100% | $0.1979 \pm 0.0039$ |
| `fixed_1` | `burst` | 3 | $342.0 \pm 0.0$ | $2.28 \pm 0.04$ | $4.78 \pm 0.00$ | $4.9390 \pm 0.0047$ | $21.79 \pm 0.16$ | 0.00% | 100% | $0.1430 \pm 0.0023$ |
| `fixed_2` | `burst` | 3 | $162.0 \pm 0.0$ | $4.39 \pm 0.03$ | $4.78 \pm 0.00$ | $4.9377 \pm 0.0030$ | $21.59 \pm 0.19$ | 0.00% | 100% | $0.0995 \pm 0.0008$ |
| `threshold` | `burst` | 3 | $258.0 \pm 0.0$ | $4.36 \pm 0.06$ | $4.78 \pm 0.00$ | $4.9374 \pm 0.0028$ | $21.85 \pm 0.39$ | 0.00% | 100% | $0.1163 \pm 0.0080$ |
| `adaptive` | `burst` | 3 | $234.0 \pm 0.0$ | $3.07 \pm 0.03$ | $4.78 \pm 0.00$ | $4.9397 \pm 0.0021$ | $21.97 \pm 0.50$ | 0.00% | 100% | $0.1196 \pm 0.0014$ |
| `fixed_0.5` | `ramp` | 3 | $606.0 \pm 0.0$ | $1.37 \pm 0.03$ | $5.13 \pm 0.00$ | $5.3195 \pm 0.0050$ | $21.50 \pm 0.47$ | 0.00% | 100% | $0.2008 \pm 0.0015$ |
| `fixed_1` | `ramp` | 3 | $342.0 \pm 0.0$ | $1.81 \pm 0.03$ | $5.13 \pm 0.00$ | $5.3206 \pm 0.0022$ | $21.46 \pm 0.58$ | 0.00% | 100% | $0.1455 \pm 0.0015$ |
| `fixed_2` | `ramp` | 3 | $162.0 \pm 0.0$ | $4.91 \pm 0.03$ | $5.13 \pm 0.00$ | $5.3209 \pm 0.0015$ | $21.32 \pm 0.06$ | 0.00% | 100% | $0.1015 \pm 0.0020$ |
| `threshold` | `ramp` | 3 | $394.0 \pm 6.9$ | $1.03 \pm 0.08$ | $5.13 \pm 0.00$ | $5.3193 \pm 0.0021$ | $21.35 \pm 0.12$ | 0.00% | 100% | $0.1553 \pm 0.0015$ |
| `adaptive` | `ramp` | 3 | $222.0 \pm 0.0$ | $2.36 \pm 0.08$ | $5.13 \pm 0.00$ | $5.3214 \pm 0.0062$ | $21.21 \pm 0.17$ | 0.00% | 100% | $0.1157 \pm 0.0005$ |

- **Verified Track 2 Sweep Findings ($N=1$, `cap5`, `cap20`, `bd4`, `bd12`):**
  - **Capacity scaling (`cap5` / `cap20`):** `adaptive` lowered message overhead by `35.1%` (`342 -> 222` msgs) under both $5\text{ Mbps}$ and $20\text{ Mbps}$ bottleneck capacities with `0.00%` loss; latency improved at `cap20` (`3.012 s` vs `4.422 s` for `threshold`), while `cap5` yielded `4.170 s` vs `2.385 s` for `fixed_1`.
  - **Burst duration (`bd4` / `bd12`):** Shorter `4 s` bursts showed faster relaxation (`210` msgs, `-38.6%` vs `fixed_1`), while `12 s` bursts stayed responsive longer (`246` msgs, `-28.1%` vs `fixed_1`, maintaining `2.998 s` detection latency vs `4.415 s` for `threshold`).

### 9.2 Track 3 Aggregated Summaries by Strategy (Historical v1, v2 Mitigation, and Detection-Only Separated)

#### Historical Baseline v1 (`artifacts/iot_adaptive/`)
| Strategy | Mean Attack Msgs (SYN/UDP/ICMP) | Benign Msgs | Overhead vs `fixed_1` (Attack / Benign) | Mean Attack Det. Latency (s) | Mean DROP Install (ms) | Attack Blocked | Total False Positives | Mean Attack CPU (s) |
|:---|---:|---:|---:|---:|---:|---:|---:|---:|
| `fixed_5` | 35.0 | 31 | -78.5% / -80.5% | 3.656 | 0.229 | 3 / 3 | 3 (`syn_fixed_5`) | 2.4653 |
| `fixed_1` | 163.0 | 159 | Baseline | 0.815 | 0.318 | 3 / 3 | 0 | 2.1694 |
| `threshold` | 91.0 | 79 | -44.2% / -50.3% | 1.173 | 0.376 | 3 / 3 | 0 | 1.4956 |
| `adaptive` | 91.0 | 87 | -44.2% / -45.3% | 1.888 | 0.527 | 3 / 3 | 1 (`udp_adaptive`) | 1.9059 |

#### Mitigation-Enabled Re-Evaluation v2 (`artifacts/iot_adaptive_v2/`)
| Strategy | Mean Attack Msgs | Benign Msgs | Overhead vs `fixed_1` (Attack / Benign) | Mean Attack Det. Latency (s) | Mean DROP Install (ms) | Attack Blocked | Unique-Flow F1 | Benign Host FPs | Mean Attack CPU (s) |
|:---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `fixed_2` | 83.0 | 79 | -49.1% / -50.3% | 1.088 | 0.282 | 3 / 3 | 1.0000 | 0 | 1.2703 |
| `fixed_1` | 163.0 | 159 | Baseline | 1.141 | 0.304 | 3 / 3 | 0.5000 (`FN=6`) | 0 | 2.2417 |
| `threshold` | 91.0 | 83 | -44.2% / -47.8% | 1.116 | 0.398 | 3 / 3 | 1.0000 | 0 | 1.4895 |
| `adaptive` | 92.3 | 87 | -43.4% / -45.3% | 1.949 | 0.475 | 3 / 3 | 0.7500 | 2 | 1.9805 |

#### Detection-Only Evaluation (`artifacts/iot_adaptive_detection_only/`, `DROP` Disabled)
| Strategy | Mean Attack Msgs | Benign Msgs | Overhead vs `fixed_1` (Attack / Benign) | Mean Attack Det. Latency (s) | Mean Attack CPU (s) | Unique-Flow Recall | Unique-Flow F1 | Unique-Flow FPR (95% CI) |
|:---|---:|---:|---:|---:|---:|---:|---:|---:|
| `fixed_2` | 79.0 | 79 | -50.3% / -50.3% | 1.175 | 4.3135 | 1.0000 | 1.0000 | 0.0000 `[0.0000, 0.0714]` |
| `fixed_1` | 159.0 | 159 | Baseline | 0.809 | 9.7968 | 1.0000 | 1.0000 | 0.0000 `[0.0000, 0.0714]` |
| `threshold` | 203.0 | 79 | +27.7% / -50.3% | 1.065 | 18.4257 | 1.0000 | 0.9997 | 0.0625 `[0.0215, 0.1684]` |
| `adaptive` | 127.0 | 91 | -20.1% / -42.8% | 1.504 | 11.1422 | 1.0000 | 0.9996 | 0.1000 `[0.0435, 0.2136]` |

---

## 10. Limitations & Contradictions Found in Repository

### 10.1 Contradictory or Outdated Documentation Numbers
1. **`README.md` Remaining Inconsistencies:** While `README.md` was updated with `0.9914` F1 and Track 2 (`186.0` / `234.0` / `222.0` msgs), `README.md:78` still states `"69 passing unit tests"`, whereas the repository currently contains `80` `test_*` functions across `tests/` (`73`) and `adaptive_monitoring/tests/` (`7`). `README.md:218` references strict `sklearn.pipeline.Pipeline` usage, whereas `scripts/train_and_evaluate_mininet.py` trains raw NumPy arrays directly.
2. **`iot_adaptive_summary.md` Column Label:** Labels `sensor_iperf_kbps` as `"Sensor UDP (kbps)"` across `iot_adaptive/`, `iot_adaptive_v2/`, and `iot_adaptive_detection_only/`, whereas `scripts/run_iot_adaptive_eval.py:278` executes **TCP** `iperf3` (`-b 96K` without `-u`).
3. **Track 3 Directory Divergence & Packaging:** `scripts/package_evaluations.py` / `Evaluations/03_IoT_Adaptive_Defense/` currently packages the historical `artifacts/iot_adaptive/` baseline (`fixed_5`, no `flow_predictions.csv`), while the newer `artifacts/iot_adaptive_v2/` (`fixed_2`, `FN=6` on `fixed_1`, `2.5%` sensor loss in `syn_fixed_2`) and `artifacts/iot_adaptive_detection_only/` suites plus `artifacts/track3_final_comparison_report.md` reside in `artifacts/`.

### 10.2 Technical & Experimental Limitations
1. **Track 2 vs. Track 3 Equation Divergence:** `adaptive_monitoring/ryu_app.py:132-152` and `adaptive_monitoring/logic.py:73-96` implement different slope/surge definitions (Section 5.1 & 7.3F).
2. **Track 3 Sample Size ($N=1$) & Underpowered Benign Sample (`n = 48–50`):** Every cell in `iot_adaptive/`, `iot_adaptive_v2/`, and `iot_adaptive_detection_only/` ran once ($N=1$), with only `48–50` unique benign 5-tuples per strategy (`~0.020` FPR resolution), causing overlapping 95% Wilson confidence intervals across strategies.
3. **No Continuous Confidence in Urgency Fusion:** `attack_boost` is binary (`{0.0, 1.0}`); `port_util` scans `tot_kbps` *before* skipping blocked-IP rows (`controller/ddos_detector.py:113-125`), and `packetins` (`line 145`) is not divided by `elapsed_sec` (not true velocity).
4. **Slowloris FPR & Imbalanced ICMP Test Runs:** Mininet LightGBM has `7.54%` FPR on `run_11_lowrate_slowloris`, and `run_08_icmp_flood` / `run_09_icmp_smurf` contain only `24` attack rows each.
5. **Pre-ML Volumetric Guard & Aggregate Counter:** `controller/ddos_detector.py:590` bypasses ML inference when `pktcount < 5 and pktrate < 15 and tot_kbps < 20.0`, and logs `volumetric_guard` only as an aggregate counter without per-skipped-row ground truth.
6. **Unimplemented Planned Features:** Track 2 alternate-path rerouting (`s1->s4->s5->s6`) remains unimplemented. *(Note: `dashboard/` was implemented on `2026-12-08`; see Section 13 Addendum below.)*
7. **Local macOS Test Environment Note:** On macOS (`Python 3.14`), stdlib-only discovery cannot run test modules importing `pytest` or `joblib` (`test_detector.py`, `test_features.py`, `test_logic.py`, `test_detector_live.py`); only stdlib modules (`test_stats_collector.py`, `test_topo_iot.py`, `test_traffic_cleanup.py`, `test_adaptive_patterns_and_thresholds.py`, `test_dashboard.py`) run cleanly (`60` test methods passed; `89` total `test_*` functions across all test files).

---

## 11. Verified Research Contributions

| Contribution | Status | Verification Evidence |
|---|---|---|
| **18-Feature OpenFlow Parity Engine** | Implemented & Unit-Tested + Live-Run | `controller/ryu_apps/stats_collector.py`, `tests/test_stats_collector.py` |
| **Scenario-Separated Mininet Re-Training (Phase 1.5b)** | Implemented & Evaluated (`186,899` rows) | `scripts/preprocess_mininet.py`, `scripts/train_and_evaluate_mininet.py`, `artifacts/mininet/mininet_evaluation_summary.json` |
| **Line-Rate OpenFlow `DROP` Mitigation (`priority=65535`)** | Implemented, Unit-Tested & Live-Verified (`24/24` v1+v2 attack runs) | `mitigation/flow_rules.py`, `tests/test_detector_live.py`, `artifacts/iot_adaptive*/manifest.json` |
| **EWMA/Slope Adaptive Congestion Polling (Track 2)** | Implemented, Unit-Tested & Evaluated (`57` runs) | `adaptive_monitoring/{logic.py,ryu_app.py,run_matrix.py}`, `adaptive_monitoring/results/` |
| **4-Signal IoT Urgency Fusion + ML Defense (Track 3)** | Implemented & Evaluated Across 3 Separate Suites (`48` total runs) | `controller/ddos_detector.py`, `scripts/run_iot_adaptive_eval.py`, `artifacts/iot_adaptive/`, `artifacts/iot_adaptive_v2/` |
| **Detection-Only & Post-Guard Classification Audit** | Implemented & Verified (`32/32` v2 + detection-only runs) | `scripts/evaluate_iot_classification.py`, `artifacts/iot_adaptive_detection_only/`, `artifacts/track3_final_comparison_report.md` |
| **Automated Attack Target IP Guard (`validate_testbed_target`)** | Implemented & Smoke-Tested | `traffic_gen/attack_traffic.py:28-37` |
| **Implemented Without Dedicated Unit Tests** | Implemented Scripts & Plotters Only | `scripts/train_and_evaluate_mininet.py`, `scripts/run_iot_adaptive_eval.py`, `scripts/evaluate_iot_classification.py`, `scripts/plot_iot_adaptive.py`, `adaptive_monitoring/plot_results.py`, `scripts/package_evaluations.py` |
| **Documented / Planned Only (Not Implemented)** | Stub / Comment Only | `dashboard/__init__.py` (`# Stub`), Track 2 alternate-path rerouting (`s1->s4->s5->s6`), continuous ML probability weighting in urgency fusion |

---

## 12. Missing Evidence and Unresolved Questions

1. **Low Benign Power & $N=1$ in Track 3:** Each cell ran once ($N=1$) with only `48–50` unique benign 5-tuples (`~2%` FPR step per flow), so multi-run variance and tight FPR separation remain unmeasured.
2. **Pre-ML `volumetric_guard` Skip Granularity:** `controller/ddos_detector.py` logs `volumetric_guard` as an aggregate counter without per-skipped-row ground truth, preventing exact post-hoc `GT=1` vs `GT=0` attribution for skipped flows.
3. **In-Memory vs. Disk Feature Parity Audit (`max_kbps` in `compute_iot_urgency_signal`):** Blocked-IP flows are skipped for `effective_flows` but still contribute to `max_kbps` (`controller/ddos_detector.py:113-125`).
4. **No End-to-End Packet-Level Time-to-Block Measurement Beyond Polling Interval:** `detection_latency_sec` measures onset-to-first-alert (`0.061–5.531 s`), and `mitigation_rule_install_ms` measures `install_drop_rule()` execution (`0.079–1.068 ms`), leaving the OVS switch-table commit + residual in-flight queue drain time unmeasured.

---

## Evidence Inventory

- **Source Code:**
  - `controller/ddos_detector.py` (`LiveDDoSDetectorApp`, `compute_iot_urgency_signal`, `choose_iot_poll_interval`)
  - `controller/ryu_apps/stats_collector.py` (`StatsCollectorApp`, `StatsFeatureEngine`, `KAGGLE_FEATURE_COLUMNS`, `compute_pairflow`)
  - `mitigation/flow_rules.py` (`install_drop_rule`, `remove_drop_rule`, `PROTECTED_IPS`, `is_ip_blocked`)
  - `topology/topo_iot.py` (`IoTTopology`, `IoTCLI`)
  - `adaptive_monitoring/logic.py`, `adaptive_monitoring/ryu_app.py`, `adaptive_monitoring/topology.py`, `adaptive_monitoring/run_experiment.py`, `adaptive_monitoring/run_matrix.py`, `adaptive_monitoring/plot_results.py`
  - `scripts/preprocess_mininet.py`, `scripts/preprocess_kaggle.py`, `scripts/phase15_common.py`, `scripts/train_and_evaluate_mininet.py`, `scripts/validate_live.py`, `scripts/run_iot_adaptive_eval.py`, `scripts/evaluate_iot_classification.py`, `scripts/plot_iot_adaptive.py`, `scripts/package_evaluations.py`
  - `ml/common/metrics.py`, `ml/inference/detector.py`, `ml/models/train_lightgbm.py`, `traffic_gen/attack_traffic.py`
- **Configurations & Schemas:**
  - `configs/config.yaml`, `configs/feature_schema_kaggle.json`
- **Models & Metadata:**
  - `artifacts/models/best_model_mininet.joblib`, `artifacts/models/best_model_mininet_meta.json`
  - `artifacts/mininet/lightgbm.joblib`, `artifacts/mininet/random_forest.joblib`, `artifacts/mininet/best_model_mininet.joblib`, `artifacts/mininet/best_model_mininet_meta.json`, `artifacts/mininet/mininet_evaluation_summary.json`, `artifacts/mininet/mininet_model_report.md`
  - `artifacts/kaggle/best_model.joblib`, `artifacts/kaggle/best_model_meta.json`, `artifacts/kaggle/stage4_report.md`, `artifacts/kaggle/stage4_extended_report.md`
- **Processed Datasets & Reports:**
  - `data/processed/mininet/train.csv`, `data/processed/mininet/val.csv`, `data/processed/mininet/test_unseen.csv`, `data/processed/mininet/dataset_report.md`
  - `artifacts/live/live_summary.md`, `docs/PHASE_1_5_DECISION.md`, `model_comparison_report.md`
- **Track 2 Raw Artifacts (`adaptive_monitoring/`):**
  - 57 valid experiment directories + 1 `smoke_burst_adaptive` directory under `adaptive_monitoring/results/` (each with `manifest.json`, `controller_samples.csv`, `sampler_100ms.csv`, `ping_delay.log`, `iperf_*.log`)
  - `adaptive_monitoring/plots/results_summary.md` + 6 PNG figures
- **Track 3 Raw Artifacts (`artifacts/iot_adaptive/`, `artifacts/iot_adaptive_v2/`, `artifacts/iot_adaptive_detection_only/`):**
  - 16 v1 experiment directories (`{syn,udp,icmp,benign}_{fixed_5,fixed_1,threshold,adaptive}`) + `iot_adaptive_summary.md` + 4 PNG figures in `artifacts/iot_adaptive/plots/`
  - 16 v2 mitigation-enabled runs and 16 detection-only runs (`{syn,udp,icmp,benign}_{fixed_2,fixed_1,threshold,adaptive}`), plus `iot_adaptive_summary.md`, `iot_classification_metrics.{json,md}`, and `artifacts/track3_final_comparison_report.md`
- **Unit Test Files:**
  - `adaptive_monitoring/tests/test_logic.py`, `tests/test_adaptive_patterns_and_thresholds.py`, `tests/test_dashboard.py`, `tests/test_detector_live.py`, `tests/test_detector.py`, `tests/test_features.py`, `tests/test_stats_collector.py`, `tests/test_topo_iot.py`, `tests/test_traffic_cleanup.py`

---

## 13. Update Addendum (`2026-12-08`)

Following the `d0fd9d0` baseline audit above, two major capabilities were implemented and verified:

1. **Interactive 6-Switch IoT Web Dashboard (`dashboard/`):**
   - `dashboard/topology_6sw_iot.py` (`Demo6SwitchIoTTopo`, `HOST_SPECS`, `build_primary_flow_rules`): combines the 6-switch dual-path core (`s1`–`s6`) with 9 hosts (`h_sensor1`, `h_sensor2`, `h_camera1`, `h_att1`–`h_att3` on `s1`; `h3`, `h4`, `h_server` at `10.0.0.100` on `s6`).
   - `dashboard/server.py` (`DashboardEngine`, `create_handler`): Python 3.9 stdlib HTTP + JSON API server supporting both **Simulation Mode (`--simulate`)** on any OS and **Live Mininet + Ryu Mode (`--live`)** via `/tmp/sdn_dashboard_cmd.json` and `/tmp/sdn_dashboard_state.json`.
   - `dashboard/ryu_demo_app.py` (`DashboardMonitorApp`): OpenFlow 1.3 Ryu controller integrating Track 2 `adaptive_monitoring/logic.py` interval adaptation with 18-feature LightGBM DDoS detection, micro-flow aggregation (`EDGE_FLOW_AGG_THRESHOLD = 40`), and line-rate `DROP` flagging (`ACTIVE` → `INACTIVE` with `PROTECTED_IPS` guard).
   - `dashboard/static/{index.html,app.js,style.css}`: SVG dual-path topology UI, live strategy selector, per-host TCP/UDP/ICMP flood actions, and live controller event log.
   - Verified by 5 unit/integration test cases in `tests/test_dashboard.py`.

2. **Track 2 Extended `random_mix` Pattern & Dual-Threshold (`60%` / `80%`) Evaluation (`adaptive_monitoring/`):**
   - `adaptive_monitoring/logic.py`: added `random_mix` (`EXTENDED_PATTERNS`, `ALL_PATTERNS = ("stable", "burst", "ramp", "random_mix")`), `pattern_streams()`, `pattern_rate_at()`, `scheduled_episodes()`, and `evaluate_threshold_metrics()` for multi-episode recall and latency tracking at `CONGESTION_THRESHOLDS = (0.60, 0.80)`.
   - `adaptive_monitoring/ryu_app.py`: expanded proactive `RULES` for `h1`/`h2` ↔ `h3`/`h4` reachability and added dynamic `congestion_threshold` reading from `/tmp/adm_config.json`.
   - `adaptive_monitoring/run_experiment.py`, `run_matrix.py`, `plot_results.py`: added `--congestion-threshold`, `--seed`, `--all-patterns`, `--patterns`, `--strategies`, auto-discovery of Mininet/matplotlib Python interpreters, `threshold_eval` in `manifest.json`, and extended 4-pattern + per-pattern timeline plots saved in `adaptive_monitoring/plots3/`.
   - Verified by `tests/test_adaptive_patterns_and_thresholds.py` (3 tests) and expanded `adaptive_monitoring/tests/test_logic.py` (8 tests). Total repository unit tests: **89 `test_*` functions**.
