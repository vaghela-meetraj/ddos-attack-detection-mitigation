# ML-Based DDoS Detection, Mitigation & Adaptive Monitoring for SDN-Enabled IoT Networks

A production-grade Software-Defined Networking (SDN) framework developed using OpenFlow 1.3, Ryu, Mininet, LightGBM, and Scikit-Learn. The system addresses real-time IoT DDoS security, control-plane scalability, and live operator visualization across three integrated tracks and an interactive web dashboard:
1. **Track 1: Real-Time ML-Based DDoS Detection & Line-Rate Mitigation** on an IoT edge network.
2. **Track 2: Adaptive SDN Monitoring Framework** that dynamically optimizes control-plane polling frequency to balance statistics overhead against congestion detection latency on multi-path topologies.
3. **Track 3: Integrated IoT Adaptive ML Defense** uniting Track 2 adaptive polling (4-signal urgency fusion) with Track 1 LightGBM detection and automated OpenFlow `DROP` mitigation.
4. **Interactive 6-Switch IoT Web Dashboard** (`dashboard/`) supporting both standalone **Simulation Mode** (any OS, no root required) and **Live Mininet + Ryu Mode** (Ubuntu VM).

---

## System Architecture

### Track 1: Real-Time ML DDoS Detection & Mitigation (1-Switch IoT Edge)
- **Network Topology**: Single OpenFlow 1.3 switch (`s1`) connecting 10 heterogeneous nodes:
  - 4 Periodic IoT sensors (`h_sensor1`–`h_sensor4`, 10 Mbps links) sending telemetry.
  - 1 Video surveillance streaming camera (`h_camera1`, 100 Mbps link).
  - 1 Smart home user client (`h_user1`, 100 Mbps link) generating bursty HTTP traffic.
  - 1 Central edge gateway server (`h_server`, 10.0.0.100) running HTTP (port 80) and MQTT (port 1883).
  - 3 Compromised attacker bot nodes (`h_att1`–`h_att3`, 100 Mbps links).
- **Inference Engine**:
  - OpenFlow 1.3 `PortStats` and `FlowStats` asynchronous collector polling switch counters.
  - 18 runtime features extracted matching standard Kaggle and Mininet network schemas.
  - Champion LightGBM classifier (99.14% full-dataset F1 / 95.94% unseen-attack F1, 0.1524 ms single-sample inference latency) detecting TCP SYN floods, volumetric UDP floods, ICMP floods, and low-rate attacks.
- **Automated Mitigation**:
  - Proactive line-rate mitigation installing hardware OpenFlow `priority=65535` DROP rules (`nw_src=<attacker_ip>, actions=drop`) directly onto switch `s1`.
  - Whitelist protection ensuring legitimate IoT sensors and edge servers are never blacklisted.

### Track 2: Adaptive SDN Monitoring Framework (6-Switch Multi-Path)
- **Network Topology**: Six OpenFlow 1.3 switches forming two parallel paths:
  - Primary path: `s1 -> s2 -> s3 -> s6` (10 Mbps bottleneck link at `s2-eth2`).
  - Alternate path: `s1 -> s4 -> s5 -> s6` (reserved for traffic rerouting policies).
  - Terminal hosts: `h1`, `h2` at `s1`; `h3`, `h4` at `s6`.
- **Dynamic Polling Formulation**:
  - Link utilization: $\text{util} = \frac{\Delta \text{bytes} \times 8}{\Delta t \times C}$ where $C = 10 \text{ Mbps}$.
  - Exponentially Weighted Moving Average (EWMA) with smoothing factor $\alpha = 0.5$:
    $$\bar{U}_k = 0.5 \cdot \text{util}_k + 0.5 \cdot \bar{U}_{k-1}$$
  - First-derivative rate-of-change: $\text{slope} = \frac{|\text{util}_k - \text{util}_{k-1}|}{\Delta t}$.
  - Urgency score:
    $$S_k = \min(1.0, 0.5 \cdot \bar{U}_k + 0.25 \cdot \min(1.0, \text{slope}) + 0.25 \cdot \max(0, \text{util}_k - \text{util}_{k-1}))$$
  - Polling interval adaptation clamped strictly between 0.25s and 2.0s:
    $$T_{k+1} = \max(0.25, \min(2.0, 2.0 \cdot (1.0 - S_k)))$$
- **Empirical Validation**:
  - **45.6% reduction** in control-plane OpenFlow messages during stable baseline traffic (from 342.0 down to 186.0 messages, $N=3$ repeats, 30 s runs).
  - **31.6% reduction** in control-plane messages during burst traffic (342.0 down to 234.0 messages, 3.07s detection latency) and **35.1% reduction** during ramp traffic (342.0 down to 222.0 messages, 2.36s detection latency).
  - **Extended Patterns & Multi-Threshold Evaluation**: Supports `random_mix` (reproducibly combining calm fixed, burst, and ramp phases) alongside `stable`, `burst`, and `ramp`, plus episode-level recall and latency evaluation at both **60% (`6 Mbps`)** and **80% (`8 Mbps`)** congestion thresholds (`evaluate_threshold_metrics`). In 60s `random_mix` evaluation, `adaptive` achieves **100% episode recall (4/4)** with 0 false alerts at 498 messages (26.5% below `fixed_1`'s 678 messages), whereas `fixed_2` misses 2/4 episodes (50% recall) and `threshold` misses 1/4 (75% recall).
  - **Synchronized Clock Reference**: Controller and traffic clocks synchronize post-warmup via `/tmp/adm_config.json`, measuring latency directly against the 100ms kernel link sampler with zero boot offset.
  - Dynamic polling interval adaptation: contracts interval down to ~1.01s to track congestion surges while relaxing to 1.73s during uncongested network periods.

### Track 3: Integrated IoT Adaptive ML Defense (`controller/ddos_detector.py`)
- **4-Signal Urgency Fusion**: Combines `port_util` (max link kbps), windowed `packetins`, active `flows`, and binary ML `attack_boost` with `adaptive_monitoring/logic.py` interval policies (`fixed_2`, `fixed_1`, `threshold`, `adaptive`).
- **Empirical Evaluation (`artifacts/track3_final_comparison_report.md`)**:
  - **100% attacker blocking** (`12/12` attack runs in both v1 and mitigation-enabled v2) in `0.079–1.068 ms` OpenFlow `DROP` rule install time, preserving `99.4–99.5 kbps` legitimate sensor throughput (`0.0%` loss in 15/16 v2 runs).
  - **43.4%–45.3% overhead reduction** under active mitigation (`v2` vs. `fixed_1`).
  - **Detection-Only Classification Audit (`--disable-mitigation`)**: Achieves **1.0000 unique-flow recall** across all 4 strategies (`0.9996` F1 for `adaptive` across 5,632 unique flows vs. `1.0000` for `fixed_1`/`fixed_2`).

### Interactive 6-Switch IoT Web Dashboard (`dashboard/`)
- **Hybrid 6-Switch IoT Topology (`dashboard/topology_6sw_iot.py`)**: Combines the 6-switch dual-path core (`s1 -> s2 -> s3 -> s6` primary bottleneck, `s1 -> s4 -> s5 -> s6` alternate) with 9 hosts (`h_sensor1`, `h_sensor2`, `h_camera1`, `h_att1`–`h_att3` on `s1`; `h3`, `h4`, `h_server` at `10.0.0.100` on `s6`).
- **Dual Execution Modes (`dashboard/server.py`)**:
  - **Simulation Mode (`--simulate`)**: Runs anywhere (macOS/Windows/Linux, non-root) using exact `adaptive_monitoring/logic.py` formulas and Python stdlib HTTP server.
  - **Live Mininet + Ryu Mode (`--live`)**: Integrates with `dashboard/ryu_demo_app.py` (OpenFlow 1.3 + 18-feature LightGBM) via `/tmp/sdn_dashboard_cmd.json` and `/tmp/sdn_dashboard_state.json`.
- **Operator Controls**: Live strategy switching (`adaptive`, `threshold`, `fixed_0.5`, `fixed_1`, `fixed_2`), per-host TCP/UDP/ICMP flood injection, automatic/manual `ACTIVE` → `INACTIVE` OpenFlow `DROP` flagging (with protected gateway `10.0.0.100`), and live controller event log.

---

## Repository Structure

```text
ddos-attack-detection-mitigation/
├── adaptive_monitoring/            # Track 2: Adaptive Monitoring Framework
│   ├── logic.py                    # Pure adaptation policies, random_mix, 60%/80% episode evaluators
│   ├── topology.py                 # 6-Switch two-path Mininet topology
│   ├── ryu_app.py                  # OpenFlow 1.3 adaptive polling application
│   ├── run_experiment.py           # Single-cell experiment runner with 100ms kernel sampler
│   ├── run_matrix.py               # Automated matrix executor (--full, --repeats, --sweep, --all-patterns)
│   ├── plot_results.py             # Publication figure & summary generator (--threshold, timelines)
│   ├── plots/                      # Core N=3 publication figures (.png) and summary (.md)
│   ├── plots3/                     # Extended 4-pattern (incl. random_mix) & per-pattern timelines
│   └── tests/                      # Unit tests for adaptation & multi-threshold logic
├── controller/                     # Track 1 & Track 3: Ryu Controller Applications
│   ├── ddos_detector.py            # Live ML DDoS detector, DROP mitigator & Track 3 urgency fusion
│   └── ryu_apps/
│       └── stats_collector.py      # OpenFlow 1.3 18-feature extraction engine
├── dashboard/                      # Interactive 6-Switch IoT Web Console
│   ├── server.py                   # Stdlib HTTP server & Simulation / Live coordinator
│   ├── ryu_demo_app.py             # Live OpenFlow 1.3 + LightGBM dashboard controller app
│   ├── topology_6sw_iot.py         # 6-switch, 9-host dual-path IoT demo topology
│   └── static/                     # Interactive SVG topology & live control frontend
├── topology/                       # Track 1: IoT Edge Mininet Topology
│   └── topo_iot.py                 # 1-switch, 10-host testbed with custom IoT CLI
├── mitigation/
│   └── flow_rules.py               # Line-rate OpenFlow drop rule installer & PROTECTED_IPS whitelist
├── ml/                             # Offline ML Training & Legacy Inference
│   ├── models/                     # Standalone Kaggle benchmark training scripts
│   ├── preprocessing/              # Feature scaling and preprocessing pipelines
│   └── inference/                  # Legacy DDoSDetector inference module
├── scripts/                        # Mininet preprocessing/training, Track 3 evals, & plotters
├── artifacts/                      # Serialized models (.joblib), Mininet & Track 3 reports/plots
├── traffic_gen/                    # Attack and benign traffic generation scripts
├── configs/                        # Configuration YAML and OpenFlow/Kaggle feature schemas
├── docs/                           # Technical documentation and specifications
└── tests/                          # Project unit test suite (89 test functions total)
```

---

## Environment Requirements

- **Operating System**: Ubuntu 20.04 or 22.04 LTS (Native Linux, VirtualBox VM, or WSL2 with systemd).
- **Python**: Python 3.9 (required for OpenFlow 1.3 Ryu controller framework compatibility).
- **SDN Software**:
  - Open vSwitch (`openvswitch-switch`)
  - Mininet 2.3.0+
  - Ryu SDN Framework (`pip install ryu`)
- **Network Diagnostic Packages**: `hping3`, `iperf3`, `iproute2`.

---

## Installation & Setup (Ubuntu Linux)

### 1. Install System Dependencies
```bash
sudo apt update
sudo apt install -y openvswitch-switch mininet hping3 iperf3 python3-pip python3-venv git
sudo /etc/init.d/openvswitch-switch start
```

### 2. Set Up Python 3.9 Virtual Environment
```bash
# Ensure Python 3.9 is installed
sudo apt install -y python3.9 python3.9-venv python3.9-dev

# Clone repository
git clone https://github.com/vaghela-meetraj/ddos-attack-detection-mitigation.git
cd ddos-attack-detection-mitigation

# Create and activate virtualenv
python3.9 -m venv ~/venv-ryu
source ~/venv-ryu/bin/activate

# Install pinned dependencies
pip install --upgrade pip setuptools wheel
pip install -r requirements.txt
pip install ryu
```

### 3. Verify Open vSwitch & Mininet Clean Slate
```bash
sudo mn -c
```

---

## Running Track 1: Live ML DDoS Detection & Mitigation

This track demonstrates live detection of TCP SYN, UDP, and ICMP floods on the 1-switch, 10-host IoT edge network, followed by automatic line-rate OpenFlow flow blocking.

### Terminal 1: Start Ryu Real-Time ML Detector
```bash
cd ~/ddos-attack-detection-mitigation
source ~/venv-ryu/bin/activate
PYTHONPATH=. ryu-manager controller/ddos_detector.py --ofp-tcp-listen-port 6653
```
*The controller will load `artifacts/models/best_model_mininet.joblib`, configure the classification threshold (0.500), and listen for OpenFlow 1.3 connections on port 6653.*

### Terminal 2: Start Mininet IoT Testbed
```bash
cd ~/ddos-attack-detection-mitigation
sudo python3 topology/topo_iot.py
```
*The topology script creates switch `s1`, assigns static MAC/IPs to all 10 hosts, runs an initial baseline ping verification, and opens the interactive `mininet>` prompt.*

### Available Commands in `mininet>` Prompt:
```bash
# 1. View network security status table
mininet> status

# 2. Verify legitimate IoT sensor communication (0% packet loss)
mininet> check h_sensor1

# 3. Launch live DDoS attacks from bot nodes to gateway server (10.0.0.100)
mininet> attack syn      # TCP SYN flood from h_att1 (port 80)
mininet> attack udp      # Volumetric UDP flood from h_att2 (port 1883)
mininet> attack icmp     # ICMP echo flood from h_att3
mininet> attack all      # Executes all 3 attacks sequentially

# 4. Check attack bot defense status (100% packet loss - blocked at line rate)
mininet> check h_att1

# 5. Exit Mininet session
mininet> exit
```

---

## Running Track 2: Adaptive SDN Monitoring Framework

This track executes the 6-switch multi-path evaluation matrix, measuring control-plane message overhead versus congestion detection latency across 3 traffic patterns and 3 monitoring strategies.

### Terminal 1: Start Adaptive Monitoring Controller
```bash
cd ~/ddos-attack-detection-mitigation
source ~/venv-ryu/bin/activate
PYTHONPATH=. ryu-manager adaptive_monitoring/ryu_app.py --ofp-tcp-listen-port 6653
```

> **Note on Controller Preservation**: Do not run `sudo mn -c` while Ryu is active, as Mininet's default cleanup terminates listening controllers. The test runners (`run_matrix.py` and `run_experiment.py`) automatically perform safe OVS bridge and socket cleanup without interrupting the Ryu process.

### Terminal 2: Execute Experimental Matrix
You can run individual test cells or execute the complete automated 9-cell matrix:

#### Run a Single Test Cell (30–60 seconds):
```bash
# Syntax: sudo python3 adaptive_monitoring/run_experiment.py --run-id <ID> --strategy <STRATEGY> --pattern <PATTERN> --duration 30
# Strategies: fixed_0.5, fixed_1, fixed_2, threshold, adaptive
# Patterns: stable, burst, ramp, random_mix

sudo python3 adaptive_monitoring/run_experiment.py --run-id burst_adaptive --strategy adaptive --pattern burst --duration 30
sudo python3 adaptive_monitoring/run_experiment.py --run-id random_mix_adaptive --strategy adaptive --pattern random_mix --duration 60 --congestion-threshold 0.80 --seed 42
```

#### Run Automated Matrix (`--full`, `--repeats 3`, `--sweep`, `--all-patterns`):
```bash
# 45 baseline runs (5 strategies x 3 core patterns x 3 repeats) + 12 parameter sweeps
sudo python3 adaptive_monitoring/run_matrix.py --full --repeats 3 --sweep --force --duration 30

# Or run all 4 patterns (including random_mix) for 60s
sudo python3 adaptive_monitoring/run_matrix.py --full --all-patterns --duration 60 --force
```
*The matrix runner safely cleans up OVS bridges and veth interfaces between runs, enforces a 2.0-second inter-cell stabilization cooldown, auto-discovers Mininet/matplotlib Python interpreters, and saves metrics to `adaptive_monitoring/results/`.*

### Generate Publication Figures & Evaluation Markdown:
```bash
python3 adaptive_monitoring/plot_results.py [--threshold 0.80]
```
Outputs generated in `adaptive_monitoring/plots/`:
- **`tradeoff_pareto.png`**: Pareto frontier plotting control-plane messages against detection latency.
- **`overhead_comparison.png`**: Multi-pattern bar chart with exact message overhead counts above each bar.
- **`latency_comparison.png`**: Detection latency comparison in seconds across congested patterns.
- **`throughput_comparison.png`** & **`delay_comparison.png`**: Achieved iPerf3 throughput and Ping RTT comparisons.
- **`adaptation_timeline.png`** (plus `random_mix_timeline.png` & `timelines/timeline_<pattern>.png` when `random_mix` runs are present): Dual-axis real-time graph showing 100ms link utilization vs. dynamic polling interval.
- **`results_summary.md`**: Academic performance metrics table.

---

## Running Track 3: Integrated IoT Adaptive Defense

Evaluate the 4-signal urgency fusion controller (`controller/ddos_detector.py`) on `IoTTopology` across `syn`, `udp`, `icmp`, and `benign` scenarios:

### Terminal 1: Start Live ML Detector Controller
```bash
cd ~/ddos-attack-detection-mitigation
source ~/venv-ryu/bin/activate
PYTHONPATH=. ryu-manager controller/ddos_detector.py --ofp-tcp-listen-port 6653
```

### Terminal 2: Run 16-Cell Evaluation & Per-Flow Classification Audit
```bash
# Mitigation-enabled evaluation (DROP active)
sudo python3 scripts/run_iot_adaptive_eval.py --strategies fixed_2,fixed_1,threshold,adaptive --results-dir artifacts/iot_adaptive_v2 --force

# Detection-only evaluation (DROP disabled, full per-flow audit)
sudo python3 scripts/run_iot_adaptive_eval.py --disable-mitigation --strategies fixed_2,fixed_1,threshold,adaptive --results-dir artifacts/iot_adaptive_detection_only --force

# Compute unique-flow & per-observation ML metrics and plots
python3 scripts/evaluate_iot_classification.py
python3 scripts/plot_iot_adaptive.py
```
See [artifacts/track3_final_comparison_report.md](artifacts/track3_final_comparison_report.md) for the full detection-only vs. mitigation-enabled comparison.

---

## Running the Interactive Web Dashboard (`dashboard/`)

### Option A: Simulation Mode (Any OS, No Root / Mininet Required)
```bash
python3 dashboard/server.py --simulate --port 8080
```
Open `http://127.0.0.1:8080` in your browser to visualize the 6-switch dual-path IoT topology, switch polling strategies live, launch simulated TCP/UDP/ICMP floods per host, and inspect `ACTIVE` → `INACTIVE` flagging.

### Option B: Live Mininet + Ryu Mode (Ubuntu VM)
```bash
# Terminal 1: Start Dashboard Ryu OpenFlow 1.3 + LightGBM App
PYTHONPATH=. ryu-manager dashboard/ryu_demo_app.py --ofp-tcp-listen-port 6653

# Terminal 2: Start Live Mininet Topology & Web Console
sudo python3 dashboard/server.py --live --port 8080
```

---

## Machine Learning Pipeline (Model Training & Evaluation)

All training scripts adhere to project rules: Python 3.9 compatible, fixed random seed (42), and scenario-separated train/validation/unseen-test splits (no random row leakage).

### Canonical Mininet IoT Training (Phase 1.5b):
```bash
# Preprocess 13 scenario-separated Mininet runs (186,899 rows)
python3 scripts/preprocess_mininet.py

# Train & evaluate LightGBM and Random Forest on Mininet splits
python3 scripts/train_and_evaluate_mininet.py
```
Writes trained `.joblib` models, evaluation metrics JSON, confusion matrices, ROC curves, and feature importance plots to `artifacts/mininet/` and updates the champion model at `artifacts/models/best_model_mininet.joblib`.

### Legacy Kaggle Benchmark Training:
```bash
python -m ml.models.train_lightgbm
python -m ml.models.train_random_forest
python -m ml.models.train_decision_tree
```

---

## Running Unit Tests

The test suite validates data schemas, OpenFlow 18-feature parity, flow rule installation, mathematical adaptation logic, `random_mix`/multi-threshold evaluation, and the interactive dashboard:

```bash
# Run full suite in the Python 3.9 Ryu/ML virtualenv
pytest tests adaptive_monitoring/tests

# Or run stdlib-only unittest modules without ML/pytest dependencies
python3 -m unittest tests.test_stats_collector tests.test_topo_iot tests.test_traffic_cleanup tests.test_adaptive_patterns_and_thresholds tests.test_dashboard
```
Total test suite contains **89 `test_*` functions** across `tests/` and `adaptive_monitoring/tests/` (60 stdlib `unittest` cases in the 5 stdlib modules above).

---

## Ethical & Academic Use Disclaimer

This repository—including the Mininet traffic and attack simulation utilities in `traffic_gen/`—is intended **strictly for academic research, defensive evaluation, and isolated testbed experimentation** (e.g., Mininet / localhost private networks). Do not deploy or execute traffic-generation scripts against external or production networks without explicit authorization.
