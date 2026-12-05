# Track 3 Per-Strategy LightGBM Classification Metrics

- **Results Directory:** `artifacts/iot_adaptive_detection_only`
- **Threshold:** `0.500`
- **Unique-Flow Unit:** `(run_id, attack_scenario, src_ip, dst_ip, protocol, src_port, dst_port)` using `max(prediction_probability)` across polling windows.
- **Raw Obs Verified vs `controller_summary.json`:** `True`

## 1. Unique-Flow Metrics (Max-Confidence per `(run_id, scenario, 5-tuple)`)

| Strategy | Runs | Unique Flows | Benign Flows | TP | FP | TN | FN | Accuracy | Precision | Recall | F1-score | FPR | FPR 95% CI |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `fixed_2` | 4 | 3,905 | 50 | 3,855 | 0 | 50 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | [0.0000, 0.0714] |
| `fixed_1` | 4 | 4,749 | 50 | 4,699 | 0 | 50 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | [0.0000, 0.0714] |
| `threshold` | 4 | 5,555 | 48 | 5,507 | 3 | 45 | 0 | 0.9995 | 0.9995 | 1.0000 | 0.9997 | 0.0625 | [0.0215, 0.1684] |
| `adaptive` | 4 | 5,632 | 50 | 5,582 | 5 | 45 | 0 | 0.9991 | 0.9991 | 1.0000 | 0.9996 | 0.1000 | [0.0435, 0.2136] |

## 2. Per-Observation Metrics (Raw LightGBM Evaluations across Polls)

| Strategy | Raw Eval Obs | TP | FP (Total) | FP (Post-35s Attacker) | FP (True Benign) | TN | FN | Accuracy | Precision | Recall | F1-score | FPR |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `fixed_2` | 37,336 | 34,739 | 1,821 | 1,821 | 0 | 776 | 0 | 0.9512 | 0.9502 | 1.0000 | 0.9745 | 0.7012 |
| `fixed_1` | 94,676 | 84,712 | 8,397 | 8,397 | 0 | 1,564 | 3 | 0.9113 | 0.9098 | 1.0000 | 0.9528 | 0.8430 |
| `threshold` | 188,243 | 170,662 | 16,020 | 16,011 | 9 | 1,561 | 0 | 0.9149 | 0.9142 | 1.0000 | 0.9552 | 0.9112 |
| `adaptive` | 105,466 | 93,994 | 9,894 | 9,884 | 10 | 1,578 | 0 | 0.9062 | 0.9048 | 1.0000 | 0.9500 | 0.8624 |

## 3. Flows Skipped by Pre-ML Detection Guards (Excluded from LightGBM Metrics)

| Strategy | Non-IP | Protected IP | Already Blocked | Volumetric Guard | Total Skipped |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `fixed_2` | 404 | 10,876 | 0 | 2,041 | 13,321 |
| `fixed_1` | 664 | 38,718 | 0 | 1,053 | 40,435 |
| `threshold` | 940 | 88,942 | 0 | 4,027 | 93,909 |
| `adaptive` | 380 | 46,074 | 0 | 2,386 | 48,840 |

### Skip Breakdown by Scenario (`benign`, `icmp`, `syn`, `udp`)

| Strategy | Scenario | Non-IP | Protected IP | Already Blocked | Volumetric Guard |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `fixed_2` | `benign` | 79 | 208 | 0 | 14 |
| `fixed_2` | `icmp` | 106 | 214 | 0 | 11 |
| `fixed_2` | `syn` | 120 | 10,234 | 0 | 979 |
| `fixed_2` | `udp` | 99 | 220 | 0 | 1,037 |
| `fixed_1` | `benign` | 103 | 408 | 0 | 17 |
| `fixed_1` | `icmp` | 122 | 436 | 0 | 18 |
| `fixed_1` | `syn` | 268 | 37,441 | 0 | 891 |
| `fixed_1` | `udp` | 171 | 433 | 0 | 127 |
| `threshold` | `benign` | 79 | 200 | 0 | 11 |
| `threshold` | `icmp` | 245 | 537 | 0 | 17 |
| `threshold` | `syn` | 204 | 87,672 | 0 | 1,820 |
| `threshold` | `udp` | 412 | 533 | 0 | 2,179 |
| `adaptive` | `benign` | 43 | 222 | 0 | 5 |
| `adaptive` | `icmp` | 108 | 331 | 0 | 12 |
| `adaptive` | `syn` | 94 | 45,199 | 0 | 832 |
| `adaptive` | `udp` | 135 | 322 | 0 | 1,537 |
