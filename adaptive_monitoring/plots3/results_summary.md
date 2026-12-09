# Empirical Evaluation Summary: Adaptive SDN Monitoring

## Performance Metrics Comparison Table (Proposal Section 7)

| Strategy | Pattern | N | Total Messages | Detection Latency (s) | Throughput (Mbps) | Delay / Ping RTT (ms) | Packet Loss (%) | Detection Consistency | Controller CPU (s) |
| :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| `fixed_0.5` | `stable` | 4 | 756.0 ± 300.0 | N/A (No Onset) | 2.92 ± 0.02 | 21.67 ± 0.15 | 0.00% | N/A | 0.2476 |
| `fixed_1` | `stable` | 4 | 426.0 ± 168.0 | N/A (No Onset) | 2.92 ± 0.02 | 21.48 ± 0.17 | 0.00% | N/A | 0.1813 |
| `fixed_2` | `stable` | 4 | 204.0 ± 84.0 | N/A (No Onset) | 2.92 ± 0.02 | 21.57 ± 0.21 | 0.00% | N/A | 0.1284 |
| `threshold` | `stable` | 4 | 204.0 ± 84.0 | N/A (No Onset) | 2.92 ± 0.02 | 21.52 ± 0.11 | 0.00% | N/A | 0.1274 |
| `adaptive` | `stable` | 4 | 237.0 ± 102.0 | N/A (No Onset) | 2.92 ± 0.02 | 21.75 ± 0.13 | 0.00% | N/A | 0.1373 |
| `fixed_0.5` | `burst` | 4 | 753.0 ± 294.0 | 1.14 ± 0.15 | 4.61 ± 0.33 | 21.69 ± 0.28 | 0.00% | 100% | 0.2442 |
| `fixed_1` | `burst` | 4 | 426.0 ± 168.0 | 2.17 ± 0.23 | 4.61 ± 0.33 | 21.75 ± 0.15 | 0.00% | 100% | 0.1797 |
| `fixed_2` | `burst` | 4 | 204.0 ± 84.0 | 4.52 ± 0.26 | 4.61 ± 0.33 | 21.57 ± 0.16 | 0.00% | 100% | 0.1268 |
| `threshold` | `burst` | 4 | 306.0 ± 96.0 | 4.50 ± 0.27 | 4.61 ± 0.33 | 21.83 ± 0.32 | 0.00% | 100% | 0.1469 |
| `adaptive` | `burst` | 4 | 285.0 ± 102.0 | 3.21 ± 0.27 | 4.61 ± 0.33 | 21.87 ± 0.45 | 0.00% | 100% | 0.1479 |
| `fixed_0.5` | `ramp` | 4 | 756.0 ± 300.0 | 1.37 ± 0.03 | 5.23 ± 0.20 | 21.43 ± 0.41 | 0.00% | 100% | 0.2563 |
| `fixed_1` | `ramp` | 4 | 426.0 ± 168.0 | 1.83 ± 0.06 | 5.23 ± 0.20 | 21.38 ± 0.50 | 0.00% | 100% | 0.1830 |
| `fixed_2` | `ramp` | 4 | 204.0 ± 84.0 | 4.67 ± 0.48 | 5.23 ± 0.20 | 21.26 ± 0.12 | 0.00% | 100% | 0.1292 |
| `threshold` | `ramp` | 4 | 507.0 ± 226.1 | 1.10 ± 0.16 | 5.23 ± 0.20 | 21.36 ± 0.10 | 0.00% | 100% | 0.2005 |
| `adaptive` | `ramp` | 4 | 285.0 ± 126.0 | 2.61 ± 0.50 | 5.23 ± 0.20 | 21.16 ± 0.17 | 0.00% | 100% | 0.1495 |
| `fixed_0.5` | `random_mix` | 1 | 1,194 | 1.32 | 9.52 | 21.27 | 0.00% | 100% | 0.3773 |
| `fixed_1` | `random_mix` | 1 | 678 | 2.10 | 9.52 | 21.12 | 0.00% | 100% | 0.2735 |
| `fixed_2` | `random_mix` | 1 | 330 | 5.17 | 9.52 | 21.25 | 0.00% | 100% | 0.1971 |
| `threshold` | `random_mix` | 1 | 594 | 3.69 | 9.52 | 21.07 | 0.00% | 100% | 0.2650 |
| `adaptive` | `random_mix` | 1 | 498 | 3.96 | 9.52 | 21.01 | 0.00% | 100% | 0.2439 |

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

- **Baseline Overhead Reduction (Stable Traffic)**: Adaptive monitoring reduced control-plane message overhead by **44.4%** compared to Fixed 1.0s (from 426.0 down to 237.0 OpenFlow messages).
- **Dynamic Traffic Overhead Reduction (Ramp Pattern)**: Adaptive monitoring reduced control-plane message overhead by **33.1%** compared to Fixed 1.0s.
- **Targeted Burst Response**: During congestion surges, adaptive monitoring dynamically contracted its polling interval. Detection latency averaged 3.21s for adaptive vs 2.17s for fixed 1.0s.
- **Detection Responsiveness**: The adaptive policy dynamically accelerated polling when traffic surged, maintaining detection latency commensurate with polling intervals while reducing message overhead during stable periods.
- **Conclusion**: The empirical results demonstrate that adaptive monitoring balances control-plane overhead against detection latency across traffic regimes. Multi-run evaluation (`n=4` repeats) quantifies mean, standard deviation, and detection consistency across trials.
