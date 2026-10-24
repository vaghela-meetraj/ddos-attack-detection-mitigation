# Phase 1.5 — Live SDN (Mininet + Ryu) Validation & Train/Serve Skew Evaluation

## 1. Objective and Scope

Phase 1 established offline machine learning models trained on the Kaggle SDN DDoS dataset, culminating in a champion model (LightGBM) achieving 89.4% F1 and 0.8% FPR on historical benchmark splits.

**Phase 1.5 serves as the critical validation bridge between offline training and full real-time mitigation.** The primary goal is to run live Mininet IoT traffic against an OpenFlow 1.3 Ryu controller, extract runtime switch statistics matching the Kaggle schema, and evaluate whether models trained on static dataset distributions effectively transfer to live SDN environments.

Key objectives:
1. Validate live feature collection pipeline from OpenFlow hardware/software counters (`stats_collector.py`).
2. Measure train/serve feature skew between Kaggle distributions and live Mininet distributions.
3. Compare the robustness of the **18-feature model** (full schema) versus the **16-feature model** (stripped of `Protocol` and `port_no`).
4. Test smoothing logic (e.g., 2 consecutive positive polling intervals) to suppress transient false alarms.
5. Provide clear empirical decision criteria for Phase 2 (direct mitigation vs. hybrid retraining).

---

## 2. Experimental Architecture

```mermaid
graph LR
    subgraph Mininet["Mininet IoT Network"]
        Sensors["IoT Sensors<br/>(MQTT/UDP)"] --> S1["OpenFlow Switch (s1)"]
        Cameras["IP Cameras<br/>(RTSP/UDP)"] --> S1
        Attackers["Attack Bots<br/>(SYN/UDP/ICMP/Low-Rate)"] --> S1
        S1 --> Server["Victim Server<br/>(h_server:80/1883)"]
    end

    S1 <== "OpenFlow 1.3 (FlowStats / PortStats / PacketIn)" ==> Ryu["Ryu Controller<br/>(stats_collector.py)"]

    subgraph Evaluation["Evaluation & Analysis Pipeline"]
        Ryu --> LiveCSV["data/real_mininet/<run_id>.csv"]
        Ryu --> Manifest["manifest_<run_id>.json"]
        LiveCSV --> Validator["scripts/validate_live.py"]
        Validator --> Reports["artifacts/live/<br/>live_summary.md<br/>confusion_matrices.png"]
    end
```

---

## 3. Dual Model Comparison Strategy

During offline robustness checks, models trained with topological identifiers (`port_no`) or protocol flags risked overfitting to specific virtual port assignments rather than learning volumetric attack behaviors. 

Phase 1.5 simultaneously evaluates both configurations:

| Model Variant | Feature Count | Features Excluded | Motivation / Hypothesis |
|:---|:---:|:---|:---|
| **Full Champion Model** | 18 | None | Maximum theoretical capacity, but vulnerable to false alarms if Mininet port numbers differ from Kaggle switch topology. |
| **Robust Model** | 16 | `Protocol`, `port_no` | Topology-invariant; relies strictly on rate, duration, packet count, and bidirectional flow symmetry. Expected to generalize better. |

---

## 4. Evaluation Metrics & Artifacts

All live evaluations are aggregated and saved into `artifacts/live/`:

1. **Live Performance Summary (`artifacts/live/live_summary.md`)**:
   - Metrics: Precision, Recall, F1-Score, False Positive Rate (FPR).
   - Stratification: Overall and per attack vector (TCP SYN, UDP, ICMP, Low-Rate).
   - Raw Polling vs. Smoothed Polling (2-consecutive-positive-poll filter).
2. **Feature Distribution Audit**:
   - Comparison of mean, median, standard deviation, and 95th percentile ($p95$) between live Mininet flows and the Kaggle dataset.
   - Automatic flagging of features exhibiting $> 5\times$ distributional shift (primary candidates for train/serve skew).
3. **Confusion Matrices & ROC Curves (`artifacts/live/`)**:
   - Confusion matrix PNGs for both the 18-feature and 16-feature models across all test runs.
4. **Per-Run Manifests (`data/real_mininet/manifest_<run_id>.json`)**:
   - Records run duration, attack configuration, poll count, total rows, and timestamp.

---

## 5. Decision Matrix for Phase 2

At the conclusion of the 12 planned runs, empirical metrics dictate the next phase:

```mermaid
graph TD
    Start["Phase 1.5 Evaluation Complete"] --> Check{"F1 >= 0.85 &<br/>FPR <= 2.0%?"}
    Check -- "YES (Transfer Successful)" --> Phase2A["Phase 2: Direct Mitigation<br/>Push OpenFlow proactive drop rules<br/>via mitigation/flow_rules.py"]
    Check -- "NO (Distribution Skew Detected)" --> Phase2B["Phase 1.5b: Hybrid Retraining<br/>1. Identify features with >5x skew<br/>2. Add data/real_mininet/ to training split<br/>3. Refit champion model with domain adaptation<br/>4. Re-evaluate live transfer"]
```
