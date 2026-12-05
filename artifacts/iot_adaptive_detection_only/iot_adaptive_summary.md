# IoT Topology Adaptive Monitoring & ML DDoS Mitigation Evaluation

| Run ID | Strategy | Attack | Total Msgs | Avg Poll (s) | Detect Latency (s) | DROP Install (ms) | Blocked | Attacker Loss | OVS Dropped Pkts | Sensor RTT (ms) | Sensor Loss | Sensor UDP (kbps) | False Positives | CPU (s) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `syn_fixed_2` | `fixed_2` | `syn` | 79 | 2.00 | 1.198 | 0.000 | DISABLED | 0.0% | 0 | 12.34 | 0.0% | 99.4 | 0 | 3.7774 |
| `syn_fixed_1` | `fixed_1` | `syn` | 159 | 1.00 | 1.076 | 0.000 | DISABLED | 0.0% | 0 | 12.33 | 0.0% | 99.4 | 0 | 12.2725 |
| `syn_threshold` | `threshold` | `syn` | 187 | 0.76 | 1.075 | 0.000 | DISABLED | 0.0% | 0 | 12.21 | 0.0% | 99.4 | 3 | 27.0837 |
| `syn_adaptive` | `adaptive` | `syn` | 131 | 1.20 | 1.020 | 0.000 | DISABLED | 0.0% | 0 | 12.20 | 0.0% | 99.4 | 3 | 15.0848 |
| `udp_fixed_2` | `fixed_2` | `udp` | 79 | 2.00 | 1.217 | 0.000 | DISABLED | 0.0% | 0 | 12.31 | 0.0% | 99.4 | 0 | 8.7410 |
| `udp_fixed_1` | `fixed_1` | `udp` | 159 | 1.00 | 1.228 | 0.000 | DISABLED | 0.0% | 0 | 12.36 | 0.0% | 99.4 | 0 | 16.3661 |
| `udp_threshold` | `threshold` | `udp` | 211 | 0.73 | 1.103 | 0.000 | DISABLED | 0.0% | 0 | 12.20 | 0.0% | 99.5 | 0 | 27.2192 |
| `udp_adaptive` | `adaptive` | `udp` | 123 | 1.25 | 1.829 | 0.000 | DISABLED | 0.0% | 0 | 12.29 | 0.0% | 98.9 | 1 | 17.7247 |
| `icmp_fixed_2` | `fixed_2` | `icmp` | 79 | 2.00 | 1.111 | 0.000 | DISABLED | 0.0% | 0 | 12.39 | 0.0% | 99.3 | 0 | 0.4221 |
| `icmp_fixed_1` | `fixed_1` | `icmp` | 159 | 1.00 | 0.122 | 0.000 | DISABLED | 0.0% | 0 | 12.38 | 0.0% | 99.4 | 0 | 0.7518 |
| `icmp_threshold` | `threshold` | `icmp` | 211 | 0.73 | 1.018 | 0.000 | DISABLED | 0.0% | 0 | 12.32 | 0.0% | 99.4 | 0 | 0.9742 |
| `icmp_adaptive` | `adaptive` | `icmp` | 127 | 1.24 | 1.663 | 0.000 | DISABLED | 0.0% | 0 | 12.36 | 0.0% | 99.4 | 0 | 0.6171 |
| `benign_fixed_2` | `fixed_2` | `benign` | 79 | 2.00 | N/A | N/A | DISABLED | N/A | 0 | 12.45 | 0.0% | 99.5 | 0 | 0.3748 |
| `benign_fixed_1` | `fixed_1` | `benign` | 159 | 1.00 | N/A | N/A | DISABLED | N/A | 0 | 12.41 | 0.0% | 99.4 | 0 | 0.6955 |
| `benign_threshold` | `threshold` | `benign` | 79 | 2.00 | N/A | N/A | DISABLED | N/A | 0 | 12.37 | 0.0% | 99.4 | 0 | 0.3768 |
| `benign_adaptive` | `adaptive` | `benign` | 91 | 1.79 | N/A | N/A | DISABLED | N/A | 0 | 12.30 | 0.0% | 99.4 | 1 | 0.4309 |
