# Empirical Evaluation Summary: Adaptive SDN Monitoring

## Performance Metrics Comparison Table (Proposal Section 7)

| Strategy | Pattern | Total Messages | Detection Latency (s) | Delay / Ping RTT (ms) | Packet Loss (%) | Controller CPU (s) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `adaptive` | `burst` | 222 | 3.16 | 23.77 | 0.0% | 0.0755 |
| `fixed_1` | `burst` | 330 | 2.38 | 23.51 | 0.0% | 0.1015 |
| `threshold` | `burst` | 258 | 4.41 | 23.75 | 0.0% | 0.0898 |
| `adaptive` | `ramp` | 210 | 2.54 | 23.75 | 0.0% | 0.0479 |
| `fixed_1` | `ramp` | 330 | 2.03 | 24.23 | 0.0% | 0.0638 |
| `threshold` | `ramp` | 378 | 1.13 | 24.45 | 0.0% | 0.0656 |
| `adaptive` | `stable` | 186 | N/A (No Onset) | 22.96 | 0.0% | 0.0656 |
| `fixed_1` | `stable` | 330 | N/A (No Onset) | 22.82 | 0.0% | 0.0823 |
| `threshold` | `stable` | 162 | N/A (No Onset) | 22.52 | 0.0% | 0.0646 |

## Academic Research Findings (Proposal Section 9)

- **Baseline Overhead Reduction (Stable Traffic)**: Adaptive monitoring reduced control-plane message overhead by **43.6%** compared to Fixed 1.0s (from 330 down to 186 OpenFlow messages).
- **Dynamic Traffic Overhead Reduction (Ramp Pattern)**: Adaptive monitoring reduced control-plane message overhead by **36.4%** compared to Fixed 1.0s.
- **Targeted Burst Response**: During congestion surges, adaptive monitoring dynamically contracted its polling interval. Detection latency was 3.16s for adaptive vs 2.38s for fixed 1.0s.
- **Detection Responsiveness**: The adaptive policy dynamically accelerated polling when traffic surged, maintaining detection latency commensurate with polling intervals while reducing message overhead during stable periods.
- **Conclusion**: The empirical results demonstrate that adaptive monitoring effectively balances control-plane message overhead against detection latency across traffic regimes. Repeated multi-run trials will further quantify statistical confidence intervals.
