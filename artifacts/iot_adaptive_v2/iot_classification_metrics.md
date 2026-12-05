# Track 3 Per-Strategy LightGBM Classification Metrics

- **Results Directory:** `artifacts/iot_adaptive_v2`
- **Threshold:** `0.500`
- **Unique-Flow Unit:** `(run_id, attack_scenario, src_ip, dst_ip, protocol, src_port, dst_port)` using `max(prediction_probability)` across polling windows.
- **Raw Obs Verified vs `controller_summary.json`:** `True`

## 1. Unique-Flow Metrics (Max-Confidence per `(run_id, scenario, 5-tuple)`)

| Strategy | Runs | Unique Flows | Benign Flows | TP | FP | TN | FN | Accuracy | Precision | Recall | F1-score | FPR | FPR 95% CI |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `fixed_2` | 4 | 51 | 48 | 3 | 0 | 48 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | [0.0000, 0.0741] |
| `fixed_1` | 4 | 57 | 48 | 3 | 0 | 48 | 6 | 0.8947 | 1.0000 | 0.3333 | 0.5000 | 0.0000 | [0.0000, 0.0741] |
| `threshold` | 4 | 51 | 48 | 3 | 0 | 48 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | [0.0000, 0.0741] |
| `adaptive` | 4 | 51 | 48 | 3 | 2 | 46 | 0 | 0.9608 | 0.6000 | 1.0000 | 0.7500 | 0.0417 | [0.0115, 0.1398] |

## 2. Per-Observation Metrics (Raw LightGBM Evaluations across Polls)

| Strategy | Raw Eval Obs | TP | FP (Total) | FP (Post-35s Attacker) | FP (True Benign) | TN | FN | Accuracy | Precision | Recall | F1-score | FPR |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `fixed_2` | 796 | 3 | 0 | 0 | 0 | 793 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| `fixed_1` | 1,600 | 3 | 0 | 0 | 0 | 1,590 | 7 | 0.9956 | 1.0000 | 0.3000 | 0.4615 | 0.0000 |
| `threshold` | 885 | 3 | 0 | 0 | 0 | 882 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| `adaptive` | 863 | 3 | 2 | 0 | 2 | 858 | 0 | 0.9977 | 0.6000 | 1.0000 | 0.7500 | 0.0023 |

## 3. Flows Skipped by Pre-ML Detection Guards (Excluded from LightGBM Metrics)

| Strategy | Non-IP | Protected IP | Already Blocked | Volumetric Guard | Total Skipped |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `fixed_2` | 439 | 10,215 | 18,499 | 36 | 29,189 |
| `fixed_1` | 1,015 | 22,110 | 40,500 | 270 | 63,895 |
| `threshold` | 513 | 13,187 | 23,902 | 41 | 37,643 |
| `adaptive` | 295 | 21,522 | 39,112 | 148 | 61,077 |

### Skip Breakdown by Scenario (`benign`, `icmp`, `syn`, `udp`)

| Strategy | Scenario | Non-IP | Protected IP | Already Blocked | Volumetric Guard |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `fixed_2` | `benign` | 108 | 199 | 0 | 8 |
| `fixed_2` | `icmp` | 108 | 223 | 10 | 11 |
| `fixed_2` | `syn` | 105 | 9,573 | 9,360 | 8 |
| `fixed_2` | `udp` | 118 | 220 | 9,129 | 9 |
| `fixed_1` | `benign` | 265 | 404 | 0 | 18 |
| `fixed_1` | `icmp` | 207 | 433 | 19 | 19 |
| `fixed_1` | `syn` | 239 | 20,828 | 20,329 | 109 |
| `fixed_1` | `udp` | 304 | 445 | 20,152 | 124 |
| `threshold` | `benign` | 109 | 212 | 0 | 11 |
| `threshold` | `icmp` | 116 | 249 | 12 | 11 |
| `threshold` | `syn` | 168 | 12,475 | 12,238 | 10 |
| `threshold` | `udp` | 120 | 251 | 11,652 | 9 |
| `adaptive` | `benign` | 43 | 224 | 0 | 11 |
| `adaptive` | `icmp` | 71 | 247 | 35 | 9 |
| `adaptive` | `syn` | 110 | 20,804 | 20,567 | 27 |
| `adaptive` | `udp` | 71 | 247 | 18,510 | 101 |
