# Mininet Retrained Model Evaluation Report (Phase 1.5b)

**Champion Selected**: LightGBM

## 1. Overall Performance Comparison on Full Mininet Dataset (124,283 rows)

| Model | Train Time (s) | Latency (ms) | Size (KB) | Accuracy | Precision | Recall | F1 Score | FPR | ROC-AUC |
|:---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **LightGBM** | 0.126s | 0.5617 ms | 338.26 KB | 0.8460 | 0.9815 | 0.7939 | **0.8778** | 0.0345 | 0.9751 |
| **Random Forest** | 0.377s | 14.3487 ms | 964.34 KB | 0.8455 | 0.9835 | 0.7915 | **0.8771** | 0.0305 | 0.9901 |

## 2. Generalization to Unseen Attack Scenarios (Test Unseen Set - 50,592 rows)

| Model | Precision | Recall | F1 Score | FPR |
|:---|---:|---:|---:|---:|
| **LightGBM** | 0.9125 | 0.5148 | **0.6582** | 0.0524 |
| **Random Forest** | 0.9215 | 0.5168 | **0.6622** | 0.0468 |

## 3. Per-Scenario Performance Breakdown

| Scenario / Run ID | Attack Type | LightGBM F1 | LightGBM Recall | LightGBM FPR | Random Forest F1 | Random Forest Recall | Random Forest FPR |
|:---|:---|---:|---:|---:|---:|---:|---:|
| `run_01_sanity` | none | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| `run_02_benign_steady` | none | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| `run_04_syn_flood_high` | syn | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 0.0013 |
| `run_05_syn_flood_mod` | syn | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 |
| `run_06_udp_flood_high` | udp | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 |
| `run_07_udp_flood_mod` | udp | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 |
| `run_03_benign_bursty` | none | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| `run_12_mixed_multi` | mixed | 0.7522 | 0.6034 | 0.0045 | 0.7371 | 0.5836 | 0.0000 |
| `run_08_icmp_flood` | icmp | 0.8235 | 0.8750 | 0.0011 | 0.8837 | 0.7917 | 0.0000 |
| `run_09_icmp_smurf` | icmp_spoof | 0.8333 | 0.8333 | 0.0004 | 0.6667 | 0.5000 | 0.0000 |
| `run_10_lowrate_pulsing` | lowrate | 0.6935 | 0.5308 | 0.0000 | 0.6939 | 0.5313 | 0.0000 |
| `run_11_lowrate_slowloris` | slowloris | 0.6391 | 0.5054 | 0.1183 | 0.6450 | 0.5085 | 0.1061 |
| `sanity_benign` | none | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
