# DDoS Detection Architecture

## High-Level Overview
This system integrates a machine learning pipeline with a Software-Defined Networking (SDN) controller (Ryu) to detect and mitigate DDoS attacks in real-time. The architecture is split into an offline training pipeline (Windows) and an online inference pipeline (Ubuntu/Ryu).

**CRITICAL ARCHITECTURAL DECISION (Dual-Pipeline):**
During development, the architecture was tested against two completely disjoint feature pipelines:
1. **DPI-Pipeline (Synthetic Dataset):** Requires Deep Packet Inspection (`syn_ratio`, `asym_flow_ratio`, `src_ip_entropy`). 
2. **OpenFlow-Pipeline (Kaggle Dataset):** Requires ONLY standard OpenFlow controller statistics (`pktcount`, `packetins`, `byteperflow`).

*Result:* The OpenFlow-Pipeline (Kaggle) is the official recommended architecture, as it is 100% natively compatible with a standard Ryu controller and does not incur the massive latency penalties of a DPI sniffer.

## Core Components
1. **Traffic Generator & Datasets (`data/`)**: 
   - Uses contiguous time-block splitting to prevent data leakage and simulate real-world concept drift.
2. **Feature Extractor (`ml/preprocessing/`)**: 
   - Extensively parses raw packet data or OpenFlow stats into prediction windows.
3. **ML Pipeline (`ml/models/`)**: 
   - Trains and compares 10 different anomaly and classification models using `TimeSeriesSplit`. **LightGBM** is chosen as the champion for its optimal balance of accuracy, 0.8% FPR, and low latency (1.28ms). SVM and MLP are structurally incompatible with real-time SDN constraints and were excluded.
4. **Detector (`ml/inference/detector.py`)**: 
   - The inference engine that loads `best_model.joblib`. It exposes a simple API (`detect()`) for the Ryu controller to feed OpenFlow statistics into.
5. **Ryu Controller Integration (`RYU_SNIPPET.md`)**: 
   - Logic that intercepts OpenFlow `FlowStatsReply` and `PacketIn` events, buffers them into windows, triggers the Detector, and installs proactive blocking flow rules upon attack detection.

## Operational Workflow (Production)
1. **[Network Switch]** sends `FlowStats` and `PortStats` replies to the controller at fixed intervals (or floods `PacketIn` during flash crowds).
2. **[Ryu Controller]** extracts `bytecount`, `packetins`, and `pktperflow`, adding the record to a local memory buffer.
3. Once the buffer hits the `window_size`, it is sent to the **[ML Detector]**.
4. The Detector runs `model.predict()` in under 1 millisecond.
5. If classified as a DDoS attack, the Ryu Controller sends an OpenFlow `FlowMod` message back to the switch to aggressively drop traffic with a high priority rule, neutralizing the attack at line rate.
