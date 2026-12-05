# ML-Based DDoS Detection, Mitigation & Adaptive Monitoring for SDN-Enabled IoT Networks

A production-grade Software-Defined Networking (SDN) framework developed using OpenFlow 1.3, Ryu, Mininet, and Scikit-Learn. The system addresses two core challenges in modern IoT network security and control-plane scalability:
1. **Track 1: Real-Time ML-Based DDoS Detection & Line-Rate Mitigation** on an IoT edge network.
2. **Track 2: Adaptive SDN Monitoring Framework** that dynamically optimizes control-plane polling frequency to balance statistics overhead against congestion detection latency on multi-path topologies.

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
  - **45.6% reduction** in control-plane OpenFlow messages during stable baseline traffic (from 342.0 down to 186.0 messages).
  - **31.6% reduction** in control-plane messages during burst traffic (342.0 down to 234.0 messages, 3.07s detection latency) and **35.1% reduction** during ramp traffic (342.0 down to 222.0 messages, 2.36s detection latency).
  - **Synchronized Clock Reference**: Controller and traffic clocks synchronize post-warmup, measuring latency directly against the 100ms kernel link sampler with zero boot offset.
  - Dynamic polling interval adaptation: contracts interval down to ~1.01s to track congestion surges while relaxing to 1.73s during uncongested network periods.

---

## Repository Structure

```text
ddos-attack-detection-mitigation/
├── adaptive_monitoring/            # Track 2: Adaptive Monitoring Framework
│   ├── logic.py                    # Pure mathematical adaptation engine (EWMA, Urgency)
│   ├── topology.py                 # 6-Switch two-path Mininet topology
│   ├── ryu_app.py                  # OpenFlow 1.3 adaptive polling application
│   ├── run_experiment.py           # Single-cell experiment runner with kernel sampler
│   ├── run_matrix.py               # Automated 9-cell experimental matrix executor
│   ├── plot_results.py             # Academic plotting engine and summary generator
│   ├── plots/                      # Generated publication figures (.png) and summary (.md)
│   ├── results/                    # Empirical raw CSV samples and manifest JSONs
│   └── tests/                      # Unit tests for adaptation logic
├── controller/                     # Track 1: Ryu Controller Applications
│   ├── ddos_detector.py            # Live ML DDoS detector and mitigation app
│   └── ryu_apps/
│       └── stats_collector.py      # OpenFlow 1.3 flow feature extraction engine
├── topology/                       # Track 1: IoT Edge Mininet Topology
│   └── topo_iot.py                 # 1-switch, 10-host testbed with custom IoT CLI
├── mitigation/
│   └── flow_rules.py               # Line-rate OpenFlow drop rule installer & whitelist
├── ml/                             # Machine Learning Pipelines
│   ├── models/                     # Model training scripts (LightGBM, RF, SVM, etc.)
│   ├── preprocessing/              # Feature scaling and preprocessing pipelines
│   └── inference/                  # DDoSDetector inference engine
├── artifacts/                      # Serialized models (.joblib), metadata, and ROC plots
├── traffic_gen/                    # Attack and benign traffic generation scripts
├── configs/                        # Configuration YAML and Kaggle feature schemas
├── docs/                           # Technical documentation and specifications
└── tests/                          # Full project test suite (69 passing unit tests)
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

#### Run a Single Test Cell (30 seconds):
```bash
# Syntax: sudo python3 adaptive_monitoring/run_experiment.py --run-id <ID> --strategy <STRATEGY> --pattern <PATTERN> --duration 30
# Strategies: fixed_1, threshold, adaptive
# Patterns: stable, burst, ramp

sudo python3 adaptive_monitoring/run_experiment.py --run-id burst_adaptive --strategy adaptive --pattern burst --duration 30
```

#### Run Full Automated 9-Cell Matrix (~4.5 minutes):
```bash
sudo python3 adaptive_monitoring/run_matrix.py --force --duration 30
```
*The matrix runner safely cleans up OVS bridges and veth interfaces between runs, enforces a 2.0-second inter-cell stabilization cooldown, and saves metrics to `adaptive_monitoring/results/`.*

### Generate Publication Figures & Evaluation Markdown:
```bash
python3 adaptive_monitoring/plot_results.py
```
Outputs generated in `adaptive_monitoring/plots/`:
- **`tradeoff_pareto.png`**: Pareto frontier plotting control-plane messages against detection latency.
- **`overhead_comparison.png`**: Multi-pattern bar chart with exact message overhead counts above each bar.
- **`latency_comparison.png`**: Detection latency comparison in seconds during burst traffic.
- **`adaptation_timeline.png`**: Dual-axis real-time graph showing 100ms link utilization vs. dynamic polling interval.
- **`results_summary.md`**: Academic performance metrics table.

---

## Machine Learning Pipeline (Model Training & Evaluation)

All training scripts adhere to project rules: Python 3.9 compatible, fixed random seed (42), and scenario-separated train/validation/unseen-test splits (no random row leakage).

### Train Standalone Models:
```bash
# Train LightGBM classifier
python -m ml.models.train_lightgbm

# Train Random Forest classifier
python -m ml.models.train_random_forest

# Train Decision Tree
python -m ml.models.train_decision_tree
```
Each training script writes:
- Trained pipeline model (`.joblib`)
- Metrics summary JSON
- Confusion matrix plot (`.png`)
- ROC curve plot (`.png`)
- Feature importance ranking plot (`.png`)
to `artifacts/mininet/`.

---

## Running Unit Tests

The test suite validates data schemas, feature extraction calculations, OpenFlow flow rule installation, and mathematical adaptation logic:

```bash
# Run all unit tests
pytest tests adaptive_monitoring/tests
```
Expected output: **69 passed in ~1.5s**.

---

## Ethical & Academic Use Disclaimer

This repository—including the Mininet traffic and attack simulation utilities in `traffic_gen/`—is intended **strictly for academic research, defensive evaluation, and isolated testbed experimentation** (e.g., Mininet / localhost private networks). Do not deploy or execute traffic-generation scripts against external or production networks without explicit authorization.
