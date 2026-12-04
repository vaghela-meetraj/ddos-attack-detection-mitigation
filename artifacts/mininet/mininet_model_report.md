# Mininet Retrained Model Evaluation Report (Phase 1.5b)

**Champion Selected**: LightGBM

## 1. Overall Performance Comparison on Full Mininet Dataset (186,899 rows)

| Model | Train Time (s) | Latency (ms) | Size (KB) | Accuracy | Precision | Recall | F1 Score | FPR | ROC-AUC |
|:---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **LightGBM** | 0.194s | 0.1524 ms | 337.29 KB | 0.9881 | 0.9938 | 0.9889 | **0.9914** | 0.0139 | 0.9909 |
| **Random Forest** | 1.191s | 11.3476 ms | 725.6 KB | 0.9879 | 0.9941 | 0.9884 | **0.9912** | 0.0133 | 0.9985 |

## 2. Generalization to Unseen Attack Scenarios (Test Unseen Set - 54,666 rows)

| Model | Precision | Recall | F1 Score | FPR |
|:---|---:|---:|---:|---:|
| **LightGBM** | 0.9698 | 0.9491 | **0.9594** | 0.0288 |
| **Random Forest** | 0.9710 | 0.9466 | **0.9587** | 0.0276 |

## 3. Per-Scenario Performance Breakdown

| Scenario / Run ID | Attack Type | LightGBM F1 | LightGBM Recall | LightGBM FPR | Random Forest F1 | Random Forest Recall | Random Forest FPR |
|:---|:---|---:|---:|---:|---:|---:|---:|
| `run_01_sanity` | none | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| `run_02_benign_steady` | none | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| `run_04_syn_flood_high` | syn | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 |
| `run_05_syn_flood_mod` | syn | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 |
| `run_06_udp_flood_high` | udp | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 |
| `run_07_udp_flood_mod` | udp | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 |
| `run_03_benign_bursty` | none | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| `run_12_mixed_multi` | mixed | 0.9983 | 0.9965 | 0.0000 | 0.9983 | 0.9966 | 0.0000 |
| `run_08_icmp_flood` | icmp | 0.9167 | 0.9167 | 0.0004 | 0.9333 | 0.8750 | 0.0000 |
| `run_09_icmp_smurf` | icmp_spoof | 0.9091 | 0.8333 | 0.0000 | 0.5000 | 0.3333 | 0.0000 |
| `run_10_lowrate_pulsing` | lowrate | 0.9780 | 0.9575 | 0.0018 | 0.9749 | 0.9517 | 0.0018 |
| `run_11_lowrate_slowloris` | slowloris | 0.9495 | 0.9448 | 0.0754 | 0.9504 | 0.9448 | 0.0723 |
| `sanity_benign` | none | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
