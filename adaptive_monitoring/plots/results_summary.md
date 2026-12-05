# Empirical Evaluation Summary: Adaptive SDN Monitoring

## Performance Metrics Comparison Table (Proposal Section 7)

| Strategy | Pattern | N | Total Messages | Detection Latency (s) | Throughput (Mbps) | Delay / Ping RTT (ms) | Packet Loss (%) | Detection Consistency | Controller CPU (s) |
| :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| `fixed_0.5` | `stable` | 3 | 606.0 ± 0.0 | N/A (No Onset) | 2.91 ± 0.00 | 21.63 ± 0.15 | 0.00% | N/A | 0.2002 |
| `fixed_1` | `stable` | 3 | 342.0 ± 0.0 | N/A (No Onset) | 2.91 ± 0.00 | 21.44 ± 0.18 | 0.00% | N/A | 0.1445 |
| `fixed_2` | `stable` | 3 | 162.0 ± 0.0 | N/A (No Onset) | 2.91 ± 0.00 | 21.63 ± 0.21 | 0.00% | N/A | 0.1017 |
| `threshold` | `stable` | 3 | 162.0 ± 0.0 | N/A (No Onset) | 2.91 ± 0.00 | 21.57 ± 0.07 | 0.00% | N/A | 0.0994 |
| `adaptive` | `stable` | 3 | 186.0 ± 0.0 | N/A (No Onset) | 2.91 ± 0.00 | 21.77 ± 0.15 | 0.00% | N/A | 0.1067 |
| `fixed_0.5` | `burst` | 3 | 606.0 ± 0.0 | 1.07 ± 0.04 | 4.78 ± 0.00 | 21.71 ± 0.33 | 0.00% | 100% | 0.1979 |
| `fixed_1` | `burst` | 3 | 342.0 ± 0.0 | 2.28 ± 0.04 | 4.78 ± 0.00 | 21.79 ± 0.16 | 0.00% | 100% | 0.1430 |
| `fixed_2` | `burst` | 3 | 162.0 ± 0.0 | 4.39 ± 0.03 | 4.78 ± 0.00 | 21.59 ± 0.19 | 0.00% | 100% | 0.0995 |
| `threshold` | `burst` | 3 | 258.0 ± 0.0 | 4.36 ± 0.06 | 4.78 ± 0.00 | 21.85 ± 0.39 | 0.00% | 100% | 0.1163 |
| `adaptive` | `burst` | 3 | 234.0 ± 0.0 | 3.07 ± 0.03 | 4.78 ± 0.00 | 21.97 ± 0.50 | 0.00% | 100% | 0.1196 |
| `fixed_0.5` | `ramp` | 3 | 606.0 ± 0.0 | 1.37 ± 0.03 | 5.13 ± 0.00 | 21.50 ± 0.47 | 0.00% | 100% | 0.2008 |
| `fixed_1` | `ramp` | 3 | 342.0 ± 0.0 | 1.81 ± 0.03 | 5.13 ± 0.00 | 21.46 ± 0.58 | 0.00% | 100% | 0.1455 |
| `fixed_2` | `ramp` | 3 | 162.0 ± 0.0 | 4.91 ± 0.03 | 5.13 ± 0.00 | 21.32 ± 0.06 | 0.00% | 100% | 0.1015 |
| `threshold` | `ramp` | 3 | 394.0 ± 6.9 | 1.03 ± 0.08 | 5.13 ± 0.00 | 21.35 ± 0.12 | 0.00% | 100% | 0.1553 |
| `adaptive` | `ramp` | 3 | 222.0 ± 0.0 | 2.36 ± 0.08 | 5.13 ± 0.00 | 21.21 ± 0.17 | 0.00% | 100% | 0.1157 |

## Parameter Sweep Results (Proposal Section 8)

| Run ID | Strategy | Capacity (Mbps) | Burst (s) | Total Messages | Detection Latency (s) | Throughput (Mbps) | Delay (ms) | Packet Loss (%) |
| :--- | :--- | ---: | ---: | ---: | :--- | :--- | :--- | :--- |
| `burst_adaptive_bd12` | `adaptive` | 10.0 | 12 | 246 | 3.00 | 5.70 | 21.95 | 0.00% |
| `burst_adaptive_bd4` | `adaptive` | 10.0 | 4 | 210 | 3.02 | 3.84 | 21.48 | 0.00% |
| `burst_adaptive_cap20` | `adaptive` | 20.0 | 8 | 222 | 3.01 | 9.54 | 21.11 | 0.00% |
| `burst_adaptive_cap5` | `adaptive` | 5.0 | 8 | 222 | 4.17 | 2.39 | 21.75 | 0.00% |
| `burst_fixed_1_bd12` | `fixed_1` | 10.0 | 12 | 342 | 2.36 | 5.70 | 21.87 | 0.00% |
| `burst_fixed_1_bd4` | `fixed_1` | 10.0 | 4 | 342 | 2.33 | 3.84 | 21.46 | 0.00% |
| `burst_fixed_1_cap20` | `fixed_1` | 20.0 | 8 | 342 | 2.38 | 9.54 | 21.21 | 0.00% |
| `burst_fixed_1_cap5` | `fixed_1` | 5.0 | 8 | 342 | 2.38 | 2.39 | 21.99 | 0.00% |
| `burst_threshold_bd12` | `threshold` | 10.0 | 12 | 306 | 4.42 | 5.70 | 21.85 | 0.00% |
| `burst_threshold_bd4` | `threshold` | 10.0 | 4 | 198 | 4.42 | 3.84 | 21.52 | 0.00% |
| `burst_threshold_cap20` | `threshold` | 20.0 | 8 | 258 | 4.42 | 9.54 | 21.14 | 0.00% |
| `burst_threshold_cap5` | `threshold` | 5.0 | 8 | 246 | 4.47 | 2.39 | 22.28 | 0.00% |

## Academic Research Findings (Proposal Section 9)

- **Baseline Overhead Reduction (Stable Traffic)**: Adaptive monitoring reduced control-plane message overhead by **45.6%** compared to Fixed 1.0s (from 342.0 down to 186.0 OpenFlow messages).
- **Dynamic Traffic Overhead Reduction (Ramp Pattern)**: Adaptive monitoring reduced control-plane message overhead by **35.1%** compared to Fixed 1.0s.
- **Targeted Burst Response**: During congestion surges, adaptive monitoring dynamically contracted its polling interval. Detection latency averaged 3.07s for adaptive vs 2.28s for fixed 1.0s.
- **Detection Responsiveness**: The adaptive policy dynamically accelerated polling when traffic surged, maintaining detection latency commensurate with polling intervals while reducing message overhead during stable periods.
- **Conclusion**: The empirical results demonstrate that adaptive monitoring balances control-plane overhead against detection latency across traffic regimes. Multi-run evaluation (`n=3` repeats) quantifies mean, standard deviation, and detection consistency across trials.
