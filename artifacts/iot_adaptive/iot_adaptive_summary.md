# IoT Topology Adaptive Monitoring & ML DDoS Mitigation Evaluation

| Run ID | Strategy | Attack | Total Msgs | Avg Poll (s) | Detect Latency (s) | DROP Install (ms) | Blocked | Attacker Loss | OVS Dropped Pkts | Sensor RTT (ms) | Sensor Loss | Sensor UDP (kbps) | False Positives | CPU (s) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `syn_fixed_5` | `fixed_5` | `syn` | 35 | 5.00 | 5.531 | 0.079 | YES | 100.0% | 15,315 | 12.38 | 0.0% | 99.4 | 3 | 3.8717 |
| `syn_fixed_1` | `fixed_1` | `syn` | 163 | 1.00 | 1.265 | 0.163 | YES | 100.0% | 18,773 | 12.51 | 0.0% | 99.5 | 0 | 3.2976 |
| `syn_threshold` | `threshold` | `syn` | 91 | 1.80 | 1.234 | 0.186 | YES | 100.0% | 18,676 | 12.38 | 0.0% | 99.4 | 0 | 2.2571 |
| `syn_adaptive` | `adaptive` | `syn` | 91 | 1.79 | 1.896 | 0.283 | YES | 100.0% | 18,057 | 12.41 | 0.0% | 99.4 | 0 | 2.9218 |
| `udp_fixed_5` | `fixed_5` | `udp` | 35 | 5.00 | 5.376 | 0.181 | YES | 100.0% | 15,343 | 12.36 | 0.0% | 99.4 | 0 | 3.3146 |
| `udp_fixed_1` | `fixed_1` | `udp` | 163 | 1.00 | 1.049 | 0.219 | YES | 100.0% | 19,103 | 12.39 | 0.0% | 99.4 | 0 | 2.4354 |
| `udp_threshold` | `threshold` | `udp` | 91 | 1.80 | 1.199 | 0.239 | YES | 100.0% | 18,595 | 12.33 | 0.0% | 99.4 | 0 | 1.7448 |
| `udp_adaptive` | `adaptive` | `udp` | 91 | 1.78 | 1.940 | 0.231 | YES | 100.0% | 18,190 | 12.35 | 0.0% | 99.4 | 1 | 2.3145 |
| `icmp_fixed_5` | `fixed_5` | `icmp` | 35 | 5.00 | 0.061 | 0.427 | YES | 100.0% | 19,370 | 12.45 | 0.0% | 99.4 | 0 | 0.2098 |
| `icmp_fixed_1` | `fixed_1` | `icmp` | 163 | 1.00 | 0.130 | 0.573 | YES | 100.0% | 19,293 | 12.36 | 0.0% | 99.4 | 0 | 0.7753 |
| `icmp_threshold` | `threshold` | `icmp` | 91 | 1.80 | 1.086 | 0.703 | YES | 100.0% | 18,488 | 12.38 | 0.0% | 99.4 | 0 | 0.4849 |
| `icmp_adaptive` | `adaptive` | `icmp` | 91 | 1.80 | 1.829 | 1.068 | YES | 100.0% | 18,606 | 12.40 | 0.0% | 99.4 | 0 | 0.4814 |
| `benign_fixed_5` | `fixed_5` | `benign` | 31 | 5.00 | N/A | N/A | N/A | N/A | 0 | 12.39 | 0.0% | 99.4 | 0 | 0.1660 |
| `benign_fixed_1` | `fixed_1` | `benign` | 159 | 1.00 | N/A | N/A | N/A | N/A | 0 | 12.46 | 0.0% | 99.5 | 0 | 0.7311 |
| `benign_threshold` | `threshold` | `benign` | 79 | 2.00 | N/A | N/A | N/A | N/A | 0 | 12.43 | 0.0% | 99.5 | 0 | 0.3789 |
| `benign_adaptive` | `adaptive` | `benign` | 87 | 1.85 | N/A | N/A | N/A | N/A | 0 | 12.43 | 0.0% | 99.4 | 0 | 0.4264 |
