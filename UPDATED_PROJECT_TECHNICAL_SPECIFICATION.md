# Updated Project Technical Specification: DDoS Attack Detection, Mitigation, and Adaptive Monitoring in SDN-Based IoT Networks

**Audit Metadata**
- **Repository:** `ddos-attack-detection-mitigation` (`origin`: `https://github.com/vaghela-meetraj/ddos-attack-detection-mitigation`)
- **Git Commit (HEAD):** `8138b9962e814239dd9346d7486e916647c0a647` (`8138b99`, branch `main`)
- **Audit Date:** `2026-12-05` (`2026-12-05T14:04:35+05:30`)
- **Scope:** Authoritative source-code, configuration, model-artifact, and raw experimental-artifact audit across all three project tracks. All claims below are verified directly against current repository files, raw CSVs, JSON manifests, and model metadata.

---

## 1. Project Overview

This repository implements an OpenFlow 1.3 Software-Defined Networking (SDN) security and telemetry framework built with Python 3.9, Mininet, Open vSwitch (OVS), Ryu, LightGBM, and Scikit-Learn. The latest codebase comprises three distinct experimental tracks:

1. **Track 1 — ML-Based DDoS Detection on Mininet IoT Traffic (Phase 1.5 / 1.5b):**
   - Extracts 18 OpenFlow flow/port features (`configs/feature_schema_kaggle.json`) via `controller/ryu_apps/stats_collector.py` (`StatsFeatureEngine`, `StatsCollectorApp`).
   - After an initial Kaggle-to-Mininet transfer failure (`artifacts/live/live_summary.md`, `docs/PHASE_1_5_DECISION.md`: 18-feature Kaggle model F1 = `0.0665` raw on live Mininet data), LightGBM and Random Forest were retrained directly on scenario-separated Mininet runs (`186,899` rows across 13 runs) using `scripts/preprocess_mininet.py` and `scripts/train_and_evaluate_mininet.py`.
2. **Track 2 — Adaptive Congestion Monitoring Framework (`adaptive_monitoring/`):**
   - Evaluates control-plane OpenFlow `PortStats` polling overhead versus bottleneck congestion detection latency on a 6-switch, 2-path Mininet topology (`adaptive_monitoring/topology.py`: `AdaptiveTopo`).
   - Note: Track 2 detects **link congestion** ($\ge 80\%$ utilization on bottleneck interface `s2-eth2`), **not** DDoS attacks.
   - Evaluated across 57 valid experiments (45 baseline replicated runs across 5 strategies $\times$ 3 traffic patterns $\times$ 3 repeats + 12 capacity/burst parameter sweep runs), plus 1 excluded 60-second smoke test (`smoke_burst_adaptive`).
3. **Track 3 — Integrated IoT Adaptive ML DDoS Defense (`controller/ddos_detector.py`, `scripts/run_iot_adaptive_eval.py`):**
   - Combines the Mininet-trained LightGBM DDoS detector (`artifacts/models/best_model_mininet.joblib`), proactive OVS `DROP` flow rule installation (`mitigation/flow_rules.py`), and a 4-signal urgency fusion polling adapter on the 1-switch, 10-host IoT edge topology (`topology/topo_iot.py`: `IoTTopology`).
   - Evaluated across 16 Mininet experiments (4 strategies $\times$ 4 scenarios, $N=1$ per cell) in `artifacts/iot_adaptive/`.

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
  - Buffers multipart `OFPFlowStatsReply` messages (`OFPMPF_REPLY_MORE`), filters out `priority=0` table-miss and `priority=65535` drop rules in `LiveDDoSDetectorApp.flow_stats_reply_handler` (`controller/ddos_detector.py:577`), and calls `StatsFeatureEngine.extract_features_from_flows()`.
  - `packet_in_handler` installs L2/L3+L4 flows at `priority=10` (`idle_timeout = max(20, int(3 * poll_sec))`, falling back to IP-only matches if `flow_count_per_switch[dpid] > 2000`).
- **Live ML Detector & Mitigator (`controller/ddos_detector.py:LiveDDoSDetectorApp`):**
  - Extends `StatsCollectorApp`, loads `artifacts/models/best_model_mininet.joblib`, inspects flow rows in `inspect_and_mitigate_flows()`, installs OpenFlow `DROP` rules via `mitigation/flow_rules.py:install_drop_rule()`, computes the 4-signal urgency score, and adjusts `self.poll_sec` dynamically.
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
- **Deployed Ryu Model File:** `artifacts/models/best_model_mininet.joblib` (loaded first by `controller/ddos_detector.py:230`; `345,636` bytes on disk / `337.29 KB` reported for `lightgbm.joblib` in `mininet_evaluation_summary.json`; MD5 `6cb70f763471d08d2ae2097e417f56e8`, identical to `artifacts/mininet/best_model_mininet.joblib`; metadata in `artifacts/models/best_model_mininet_meta.json`, created `2026-12-04T17:38:54Z`).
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
   - Note: Track 3 adds `fixed_5` ($5.0\text{ s}$) and omits `fixed_2` and `fixed_0.5`.
2. **Threshold Strategy with Hysteresis (`threshold`, `ryu_app.py:141-147` & `logic.py:55-70`):**
   - Starts at `initial_interval = 2.0 s` (`below = 0`).
   - If $\text{util} \ge 0.60$: immediately accelerate to `0.5 s` and reset `below = 0`.
   - Else if $\text{util} < 0.50$: increment `below += 1`; relax to `2.0 s` only when `below >= 3` (3 consecutive polls below 50%).
   - Else ($0.50 \le \text{util} < 0.60$): hold `current_interval`, reset `below = 0`.
3. **Adaptive EWMA/Slope Strategy (`adaptive`) — CRITICAL CODE DISCREPANCY:**
   - **What actually ran in Track 2 (`adaptive_monitoring/ryu_app.py:135-150`):**
     $$\Delta t = \max(0.001, t_{\text{elapsed}} - t_{\text{last\_poll}})$$
     $$\text{slope}_{\text{raw}} = \frac{|\text{util}_k - \text{util}_{k-1}|}{\Delta t}, \qquad \bar{U}_k = 0.5\,\text{util}_k + 0.5\,\bar{U}_{k-1}$$
     $$S_k = \min\Bigl(1.0,\; 0.5\,\bar{U}_k + 0.25\,\min(1.0, \text{slope}_{\text{raw}}) + 0.25\,\max(0.0, \text{util}_k - \text{util}_{k-1})\Bigr)$$
     $$T_{k+1} = \max\Bigl(0.25,\; \min\bigl(2.0,\; 2.0\,(1.0 - S_k)\bigr)\Bigr)$$
     *(Note that in `ryu_app.py:149`, the third term uses raw un-normalized $\text{util}_k - \text{util}_{k-1}$ rather than dividing by $\Delta t$.)*
   - **What `adaptive_monitoring/logic.py:73-96` implements (used by unit tests & Track 3):**
     $$\bar{U}_k = \alpha\,\text{util}_k + (1 - \alpha)\,\bar{U}_{k-1}, \qquad \text{slope}_{\text{ewma}} = \frac{\bar{U}_k - \bar{U}_{k-1}}{\max(0.001, \Delta t)}$$
     $$S_k = \min\Bigl(1.0,\; 0.5\,\bar{U}_k + 0.25\,\min(1.0, |\text{slope}_{\text{ewma}}|) + 0.25\,\min\bigl(1.0, \max(0.0, \text{slope}_{\text{ewma}})\bigr)\Bigr)$$
     $$T_{k+1} = \min\Bigl(T_{\max},\; \max\bigl(T_{\min},\; T_{\max}\,(1.0 - S_k)\bigr)\Bigr)$$

### 5.2 Track 2 Experimental Design (57 Reported Experiments + 1 Smoke Run)
- **Duration:** `30 s` per experiment for all 57 reported runs (after Mininet boot/warmup and clock sync).
- **Traffic Patterns (`adaptive_monitoring/run_experiment.py:113-130, 229-258`, UDP `iperf3`, `l=1400 B`):**
  - `stable`: constant $30\%$ capacity ($3\text{ Mbps}$ at $C=10\text{ Mbps}$). No congestion onset (`onset = None`).
  - `burst`: $30\%$ baseline ($3\text{ Mbps}$) for $0\text{–}30\text{ s}$ plus $+70\%$ burst ($7\text{ Mbps}$) starting at $t=10.0\text{ s}$ for `burst_duration = 8 s` (or `4 s` / `12 s` in sweeps), totaling $100\%$ offered load.
  - `ramp`: $20\%$ baseline ($2\text{ Mbps}$), $+40\%$ at $t=10.0\text{ s}$ ($60\%$ warning), $+30\%$ at $t=20.0\text{ s}$ ($90\%$ congestion saturation).
- **Experiment Count:**
  - **45 Baseline Runs:** $5 \text{ strategies} \times 3 \text{ patterns} \times 3 \text{ repetitions}$ (`_rep1`, `_rep2`, `_rep3`), all at $C=10.0\text{ Mbps}$, `burst_duration=8 s`.
  - **12 Parameter Sweep Runs:** $3 \text{ strategies}$ (`fixed_1`, `threshold`, `adaptive`) $\times$ $4 \text{ burst perturbations}$ (`cap5`: $5\text{ Mbps}$, `cap20`: $20\text{ Mbps}$, `bd4`: $4\text{ s}$ burst, `bd12`: $12\text{ s}$ burst), $N=1$ each.
  - **1 Excluded Smoke Directory:** `smoke_burst_adaptive` (`60 s`, excluded by `plot_results.py:55`, retained on disk in `adaptive_monitoring/results/`).
- **Latency & Overhead Definitions (`run_experiment.py:315-355`, `ryu_app.py:174-185`):**
  - **Congestion Detection Latency:** `detected_sec - observed_onset_sec`, where `observed_onset_sec` is the first timestamp in `sampler_100ms.csv` (`100 ms` kernel TX byte counter on `/sys/class/net/s2-eth2/statistics/tx_bytes`) with `utilization_100ms >= 0.80`, and `detected_sec` is the first controller sample with `utilization >= 0.80`.
  - **Requests vs. Replies Accounting:** In all 57 runs, `stats_requests - stats_replies == 6` because `ryu_app.py` polls all 6 switches simultaneously (`+6` requests) and writes the final CSV row immediately before the final 6 asynchronous `OFPPortStatsReply` packets are counted.

---

## 6. Multi-Signal Urgency Fusion (Track 3)

### 6.1 Exact Function & File Location
- **Urgency Fusion Function:** `compute_iot_urgency_signal(...)` in `controller/ddos_detector.py:94-149`.
- **Interval Dispatcher:** `choose_iot_poll_interval(...)` in `controller/ddos_detector.py:152-193` (invoking `adaptive_monitoring/logic.py:adaptive_interval`, `threshold_interval`, or `fixed_interval`).
- **Invocation Site:** Called inside `LiveDDoSDetectorApp.flow_stats_reply_handler()` at `controller/ddos_detector.py:609-632`, immediately after `inspect_and_mitigate_flows()`.

### 6.2 Exact Signal Definitions, Normalization & Fusion Formula
Given `rows` (non-table-miss, non-drop-rule flows returned by `StatsFeatureEngine.extract_features_from_flows`), `packetins` (windowed PacketIn count), `n_flows`, and `attacks_in_poll` (`self.total_attacks_detected - attacks_before`), using defaults from `configs/config.yaml:41-49`:
- `ref_capacity_mbps = 10.0`
- `packetin_scale = 50.0`
- `flow_scale = 200.0`
- `ewma_alpha = 0.5`
- `min_interval_sec = 0.25`, `max_interval_sec = 2.0`

1. **Port Utilization (`port_util`):**
   - Scans `tot_kbps` across **all** rows in `rows` (note: `max_kbps` is tracked *before* skipping blocked-IP or idle flows in lines 113–125):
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
   - For `fixed_*`: returns constant $5.0$, $2.0$, $1.0$, or $0.5\text{ s}$.
   - **Polling Interval Bounds:** $T_{\min} = 0.25\text{ s}$, $T_{\max} = 2.0\text{ s}$ for `adaptive` (and `0.5 s`/`2.0 s` for `threshold`; `5.0 s` for `fixed_5`).

---

## 7. Integrated DDoS Detection and Mitigation (Track 3)

### 7.1 End-to-End Runtime Workflow (`controller/ddos_detector.py`, `mitigation/flow_rules.py`)
1. `StatsCollectorApp._monitor_loop` polls switch `s1` (`OFPFlowStatsRequest` + `OFPPortStatsRequest`, `2` requests per poll) every `self.poll_sec` seconds (`_before_poll_cycle` synchronizes with `/tmp/iot_adm_config.json`).
2. `flow_stats_reply_handler` buffers multipart replies, filters `0 < priority < 65535`, calls `StatsFeatureEngine.extract_features_from_flows()` to produce 18-feature dictionaries (`KAGGLE_FEATURE_COLUMNS`).
3. `inspect_and_mitigate_flows()` iterates over each flow row:
   - Skips empty/non-IP flows and `PROTECTED_IPS` (`10.0.0.100`, `127.0.0.1`, `0.0.0.0`).
   - Skips flows whose `src_ip` is already in `_ACTIVE_BLOCKS` (`is_ip_blocked(src_ip)`).
   - **Pre-ML Volumetric Guard (`controller/ddos_detector.py:497`):** Skips ML inference if `pktcount < 5 and pktrate < 15 and tot_kbps < 20.0`.
   - Builds the 18-element float vector via `extract_feature_vector()` and runs `self.model.predict_proba(X)[0, 1] >= self.threshold` (`0.5`).
4. On detection (`is_attack == True`), calls `mitigation/flow_rules.py:install_drop_rule(dp, src_ip, priority=65535, idle_timeout=60, hard_timeout=120)`, sending an OpenFlow 1.3 `OFPFC_ADD` `OFPFlowMod` matching `eth_type=0x0800, ipv4_src=src_ip` with empty `OFPIT_APPLY_ACTIONS` (line-rate drop).
5. `packet_in_handler` (`controller/ddos_detector.py:421-439`) also drops any subsequent `PacketIn` from an `is_ip_blocked(ip_hdr.src)` source before forwarding.
6. `flow_stats_reply_handler` then runs `compute_iot_urgency_signal()` and `choose_iot_poll_interval()` to update `self.poll_sec`.

### 7.2 Track 3 Experimental Matrix (`scripts/run_iot_adaptive_eval.py`)
- **Total Configurations:** **16** runs (`4 strategies` $\times$ `4 scenarios`, $N=1$ repetition per cell).
- **Duration & Attack Window:** `duration = 40 s` per run; attack injected during `t = 15..35 s` (`20 s` window) at `1,000 pps` (`-i u1000 -c 20000`) via `hping3`:
  - `syn`: `h_att1` (`10.0.0.11`) $\to$ `10.0.0.100:80` (`hping3 -S -p 80 -i u1000 -c 20000`)
  - `udp`: `h_att2` (`10.0.0.12`) $\to$ `10.0.0.100:1883` (`hping3 --udp -p 1883 -i u1000 -c 20000`)
  - `icmp`: `h_att3` (`10.0.0.13`) $\to$ `10.0.0.100` (`hping3 --icmp -i u1000 -c 20000`)
  - `benign`: No attacker traffic (`100%` legitimate background traffic).
- **Legitimate Background Traffic (`scripts/run_iot_adaptive_eval.py:263-303`):**
  - `h_sensor1` (`10.0.0.1`) $\to$ `10.0.0.100`: `ping -n -i 1 -c 40` (measured RTT & loss) + `iperf3 -c 10.0.0.100 -p 5201 -b 96K -t 38` (**TCP**, despite `iot_adaptive_summary.md` labeling the column *"Sensor UDP (kbps)"*).
  - `h_sensor2` (`96K`), `h_sensor3` (`96K`), `h_camera1` (`1M`): concurrent TCP `iperf3` + `1 Hz` ping streams.

### 7.3 Explicit Integration Verification (Questions A–F)

| Question | Explicit Answer | Source-Code & Experimental Evidence |
|---|---|---|
| **A. Same LightGBM model used under Fixed, Threshold, and Adaptive?** | **YES** | `LiveDDoSDetectorApp.__init__` (`controller/ddos_detector.py:229-255`) loads `artifacts/models/best_model_mininet.joblib` (`threshold=0.5`) and `extract_feature_vector()` extracts the same 18 `KAGGLE_FEATURE_COLUMNS` regardless of `self.monitor_strategy` (`fixed_5`, `fixed_1`, `threshold`, `adaptive`). |
| **B. All three strategies evaluated on the same topology and identical attack scenarios?** | **YES** (with $N=1$ per cell) | `scripts/run_iot_adaptive_eval.py:181-493` loops `for attack in (syn, udp, icmp, benign): for strat in (fixed_5, fixed_1, threshold, adaptive):` on `IoTTopology()` with identical host IPs, background `iperf3`/`ping`, and `1000 pps` `hping3` windows (`t=15..35s`). Note: `syn_fixed_5` and `udp_adaptive` incurred benign-host false-positive DROP rules mid-run. |
| **C. Separate accuracy, precision, recall, F1, and FPR available for each strategy?** | **YES (in v2 / Detection-Only Follow-Up Runs); NO in v1 (`iot_adaptive/`)** | The original 16 runs (`artifacts/iot_adaptive/`) did not log `flow_predictions.csv`. Follow-up runs in `artifacts/iot_adaptive_detection_only/` (16 runs, `DROP` disabled) and `artifacts/iot_adaptive_v2/` (16 runs, `DROP` enabled) added `flow_predictions.csv` + `scripts/evaluate_iot_classification.py` (`artifacts/track3_final_comparison_report.md`), reporting both unique-flow (5-tuple max-confidence) and per-observation Accuracy, Precision, Recall, F1, and FPR (with 95% Wilson CIs) for `fixed_2`, `fixed_1`, `threshold`, and `adaptive`. |
| **D. Is ML prediction confidence actually connected to the adaptive urgency mechanism?** | **PARTIALLY (Binary Only, NOT Continuous Confidence)** | `inspect_and_mitigate_flows` computes `prob_attack`, compares it to `0.5`, and increments `total_attacks_detected`. `flow_stats_reply_handler` (`controller/ddos_detector.py:602,609-613`) passes integer `attacks_in_poll` to `compute_iot_urgency_signal()`, which maps `attacks_in_poll > 0` to binary `attack_boost = 1.0` (`0.0` otherwise, line 147). Continuous `prob_attack` is **not** connected to urgency fusion. |
| **E. Does the system automatically install DROP rules after ML detection?** | **YES** | Immediately upon `is_attack == True` (after `PROTECTED_IPS`, `is_ip_blocked`, and the `<5 pkt / <15 pps / <20 kbps` guard), `controller/ddos_detector.py:532-538` calls `install_drop_rule(dp, src_ip, priority=65535, idle_timeout=60, hard_timeout=120)`. Verified in all 12 Track 3 attack manifests (`ovs_blocked_ips` non-empty, `attack_ping_loss_pct == 100.0%`). |
| **F. Are Track 2 and Track 3 monitoring equations identical or different?** | **DIFFERENT** | **Track 2** (`adaptive_monitoring/ryu_app.py:135-150`) uses 1 signal (bottleneck `util` on `s2-eth2`), $\text{slope}=|\text{util}-\text{last\_util}|/\Delta t$, and raw $\max(0, \text{util}-\text{last\_util})$. **Track 3** (`controller/ddos_detector.py:94-193` $\to$ `adaptive_monitoring/logic.py:73-96`) uses 4-signal `max(...)` urgency fusion (`port_util`, `packetin_stress`, `flow_stress`, binary `attack_boost`) fed into `logic.adaptive_interval()`, which differentiates EWMA: $(\bar{U}_k - \bar{U}_{k-1})/\Delta t$ for both $|\text{slope}|$ and $\max(0, \text{slope})$. |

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

### 8.2 Track 3: All 16 Raw Experimental Runs Verified (`artifacts/iot_adaptive/`)
All 16 runs verified identically across `manifest.json`, `controller_summary.json`, `controller_samples.csv`, and `artifacts/iot_adaptive/iot_adaptive_summary.md` ($N=1$ per cell, `40 s` duration, `t=15..35s` attack):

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

### 8.3 Track 3 Follow-Up Per-Strategy Classification Evaluation (`artifacts/iot_adaptive_detection_only/` & `artifacts/iot_adaptive_v2/`)
Verified from `artifacts/track3_final_comparison_report.md`, `artifacts/iot_adaptive_detection_only/iot_classification_metrics.md`, and `artifacts/iot_adaptive_v2/iot_classification_metrics.md` (`fixed_2`, `fixed_1`, `threshold`, `adaptive` $\times$ `syn`, `udp`, `icmp`, `benign`, `threshold = 0.500`, `obs_matches_controller_summary = True` across all 32 runs):

| Mode | Strategy | Unique Flows (Benign) | TP / FP / TN / FN | Unique-Flow Acc | Precision | Recall | F1 | FPR (95% Wilson CI) |
|:---|:---|---:|---|---:|---:|---:|---:|---:|
| **Detection-Only** (`DROP` off) | `fixed_2` | 3,905 (50) | 3,855 / 0 / 50 / 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 `[0.0000, 0.0714]` |
| **Detection-Only** (`DROP` off) | `fixed_1` | 4,749 (50) | 4,699 / 0 / 50 / 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 `[0.0000, 0.0714]` |
| **Detection-Only** (`DROP` off) | `threshold` | 5,555 (48) | 5,507 / 3 / 45 / 0 | 0.9995 | 0.9995 | 1.0000 | 0.9997 | 0.0625 `[0.0215, 0.1684]` |
| **Detection-Only** (`DROP` off) | `adaptive` | 5,632 (50) | 5,582 / 5 / 45 / 0 | 0.9991 | 0.9991 | 1.0000 | 0.9996 | 0.1000 `[0.0435, 0.2136]` |
| **Mitigation-Enabled** (`v2`) | `fixed_2` | 51 (48) | 3 / 0 / 48 / 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 `[0.0000, 0.0741]` |
| **Mitigation-Enabled** (`v2`) | `fixed_1` | 57 (48) | 3 / 0 / 48 / 6 | 0.8947 | 1.0000 | 0.3333 | 0.5000 | 0.0000 `[0.0000, 0.0741]` |
| **Mitigation-Enabled** (`v2`) | `threshold` | 51 (48) | 3 / 0 / 48 / 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 `[0.0000, 0.0741]` |
| **Mitigation-Enabled** (`v2`) | `adaptive` | 51 (48) | 3 / 2 / 46 / 0 | 0.9608 | 0.6000 | 1.0000 | 0.7500 | 0.0417 `[0.0115, 0.1398]` |

*(Note: `volumetric_guard` skipped `1,053–4,027` low-volume flows in detection-only runs and `36–270` in `v2`; `n = 48–50` unique benign 5-tuples gives overlapping 95% Wilson FPR confidence intervals across strategies.)*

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

- **Verified Adaptive vs. Fixed-1.0s Message Reductions:**
  - `stable`: **45.6%** fewer messages (`342.0 -> 186.0`); **26.2%** lower controller CPU (`0.1445 -> 0.1067 s`).
  - `burst`: **31.6%** fewer messages (`342.0 -> 234.0`), with detection latency `3.07 s` vs. `2.28 s` (`+0.79 s`), **30.0%** faster detection than `fixed_2` (`4.39 s`) and `threshold` (`4.36 s`).
  - `ramp`: **35.1%** fewer messages (`342.0 -> 222.0`); `threshold` increased messages to `394.0` (`+15.2%` over `fixed_1`) because `60%` stage-2 load kept `threshold` pinned at `0.5 s`.

### 9.2 Track 3 Aggregated Summary by Strategy (Across `syn`, `udp`, `icmp`, `benign`)

| Strategy | Attack Msgs (SYN/UDP/ICMP) | Benign Msgs | Overhead vs `fixed_1` (Attack / Benign) | Mean Attack Det. Latency (s) | Mean DROP Install (ms) | Attack Blocked | Total False Positives | Mean Attack CPU (s) |
|:---|---:|---:|---:|---:|---:|---:|---:|---:|
| `fixed_5` | 35 | 31 | -78.5% / -80.5% | 3.656 | 0.229 | 3 / 3 | 3 (`syn_fixed_5`) | 2.4653 |
| `fixed_1` | 163 | 159 | Baseline | 0.815 | 0.318 | 3 / 3 | 0 | 2.1694 |
| `threshold` | 91 | 79 | -44.2% / -50.3% | 1.173 | 0.376 | 3 / 3 | 0 | 1.4956 |
| `adaptive` | 91 | 87 | -44.2% / -45.3% | 1.888 | 0.527 | 3 / 3 | 1 (`udp_adaptive`) | 1.9059 |

---

## 10. Limitations & Contradictions Found in Repository

### 10.1 Contradictory or Outdated Documentation Numbers
1. **`README.md` (Resolved in Working Tree):** Previously listed `87.78%` F1 / `0.56 ms`, `43.6%` / `32.7%` / `330` messages, and `sklearn.pipeline.Pipeline` usage; updated to match `mininet_evaluation_summary.json` and `results_summary.md`.
2. **`iot_adaptive_summary.md` Column Label:** Labels `sensor_iperf_kbps` as `"Sensor UDP (kbps)"`, whereas `scripts/run_iot_adaptive_eval.py:278` executes **TCP** `iperf3` (`-b 96K` without `-u`).
3. **Track 3 v1 vs. v2/Detection-Only Coverage:** `artifacts/iot_adaptive/` used `fixed_5` and had no `flow_predictions.csv`; `artifacts/iot_adaptive_v2/` and `artifacts/iot_adaptive_detection_only/` replaced `fixed_5` with `fixed_2` and logged `flow_predictions.csv`. In `v2`, `fixed_1` recorded `FN = 6` (`Recall = 0.3333`) and `syn_fixed_2` recorded `2.5%` sensor loss (`N = 1`).

### 10.2 Technical & Experimental Limitations
1. **Track 2 vs. Track 3 Equation Divergence:** `adaptive_monitoring/ryu_app.py` and `adaptive_monitoring/logic.py` implement different slope/surge definitions (see Section 5.1 & 7.3F).
2. **Track 3 Sample Size ($N=1$):** Each of the 16 IoT cells ran only once; no multi-seed mean/standard deviation exists for Track 3, and `syn_fixed_5` (3 FPs) and `udp_adaptive` (1 FP) reflect single-run artifacts (`h_camera1` `10.0.0.5` and sensors `10.0.0.2/3` flagged during high flow churn).
3. **No Continuous Confidence in Urgency Fusion:** `attack_boost` is binary (`{0.0, 1.0}`); furthermore, `port_util` scans `tot_kbps` *before* skipping blocked-IP rows (`controller/ddos_detector.py:113-125`), and `packetins` is not divided by `elapsed_sec` (not true velocity).
4. **Slowloris FPR & Imbalanced ICMP Test Runs:** Mininet LightGBM has `7.54%` FPR on `run_11_lowrate_slowloris`, and `run_08_icmp_flood` / `run_09_icmp_smurf` only contain `24` attack rows each.
5. **Pre-ML Volumetric Guard:** `controller/ddos_detector.py:497` bypasses ML inference when `pktcount < 5 and pktrate < 15 and tot_kbps < 20.0`, meaning very stealthy low-rate single-flow probes below those thresholds are not evaluated by LightGBM in live mode.
6. **Unimplemented Planned Features:** Alternate-path rerouting (`s1->s4->s5->s6`) and `dashboard/` remain unimplemented stubs.
7. **Local Test Environment Note:** During this audit on macOS (`Python 3.14`), `pytest` was not installed locally, so `pytest tests adaptive_monitoring/tests` was not re-executed during this audit (`py_compile` and `validate_testbed_target` passed).

---

## 11. Verified Research Contributions

| Contribution | Status | Verification Evidence |
|---|---|---|
| **18-Feature OpenFlow Parity Engine** | Implemented & Unit-Tested + Live-Run | `controller/ryu_apps/stats_collector.py`, `tests/test_stats_collector.py` |
| **Scenario-Separated Mininet Re-Training (Phase 1.5b)** | Implemented & Evaluated (`186,899` rows) | `scripts/preprocess_mininet.py`, `scripts/train_and_evaluate_mininet.py`, `artifacts/mininet/mininet_evaluation_summary.json` |
| **Line-Rate OpenFlow `DROP` Mitigation (`priority=65535`)** | Implemented, Unit-Tested & Live-Verified (`12/12` runs) | `mitigation/flow_rules.py`, `tests/test_detector_live.py`, `artifacts/iot_adaptive/*/manifest.json` |
| **EWMA/Slope Adaptive Congestion Polling (Track 2)** | Implemented, Unit-Tested & Evaluated (`57` runs) | `adaptive_monitoring/{logic.py,ryu_app.py,run_matrix.py}`, `adaptive_monitoring/results/` |
| **4-Signal IoT Urgency Fusion + ML Defense (Track 3)** | Implemented, Unit-Tested & Evaluated (`16` runs) | `controller/ddos_detector.py`, `tests/test_detector_live.py`, `scripts/run_iot_adaptive_eval.py`, `artifacts/iot_adaptive/` |
| **Automated Attack Target IP Guard (`validate_testbed_target`)** | Implemented & Smoke-Tested | `traffic_gen/attack_traffic.py:28-37` |
| **Implemented but Untested Automated Suites** | Implemented, No Automated Unit Tests | `scripts/train_and_evaluate_mininet.py`, `scripts/run_iot_adaptive_eval.py`, `scripts/plot_iot_adaptive.py`, `adaptive_monitoring/plot_results.py`, `scripts/package_evaluations.py` |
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
  - `adaptive_monitoring/tests/test_logic.py`, `tests/test_detector_live.py`, `tests/test_detector.py`, `tests/test_features.py`, `tests/test_stats_collector.py`, `tests/test_topo_iot.py`, `tests/test_traffic_cleanup.py`
