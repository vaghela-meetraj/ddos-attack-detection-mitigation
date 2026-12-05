# IoT Topology Adaptive Monitoring & ML DDoS Mitigation Evaluation

| Run ID | Strategy | Attack | Total Msgs | Avg Poll (s) | Detect Latency (s) | DROP Install (ms) | Blocked | Attacker Loss | OVS Dropped Pkts | Sensor RTT (ms) | Sensor Loss | Sensor UDP (kbps) | False Positives | CPU (s) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `syn_fixed_2` | `fixed_2` | `syn` | 83 | 2.00 | 1.101 | 0.144 | YES | 100.0% | 18,541 | 12.39 | 2.5% | 99.4 | 0 | 1.8474 |
| `syn_fixed_1` | `fixed_1` | `syn` | 163 | 1.00 | 1.208 | 0.145 | YES | 100.0% | 18,892 | 12.39 | 0.0% | 99.4 | 0 | 3.3664 |
| `syn_threshold` | `threshold` | `syn` | 91 | 1.80 | 1.153 | 0.160 | YES | 100.0% | 18,910 | 12.40 | 0.0% | 99.5 | 0 | 2.2358 |
| `syn_adaptive` | `adaptive` | `syn` | 95 | 1.76 | 2.007 | 0.250 | YES | 100.0% | 18,107 | 12.37 | 0.0% | 99.4 | 1 | 3.1926 |
| `udp_fixed_2` | `fixed_2` | `udp` | 83 | 2.00 | 1.091 | 0.153 | YES | 100.0% | 18,602 | 12.36 | 0.0% | 99.5 | 0 | 1.5394 |
| `udp_fixed_1` | `fixed_1` | `udp` | 163 | 1.00 | 1.199 | 0.169 | YES | 100.0% | 18,465 | 12.43 | 0.0% | 99.4 | 0 | 2.6065 |
| `udp_threshold` | `threshold` | `udp` | 91 | 1.80 | 1.181 | 0.151 | YES | 100.0% | 17,915 | 12.52 | 0.0% | 99.4 | 0 | 1.7498 |
| `udp_adaptive` | `adaptive` | `udp` | 91 | 1.80 | 1.975 | 0.211 | YES | 100.0% | 16,399 | 12.62 | 0.0% | 99.4 | 0 | 2.3639 |
| `icmp_fixed_2` | `fixed_2` | `icmp` | 83 | 2.00 | 1.073 | 0.550 | YES | 100.0% | 17,253 | 12.62 | 0.0% | 99.5 | 0 | 0.4240 |
| `icmp_fixed_1` | `fixed_1` | `icmp` | 163 | 1.00 | 1.015 | 0.598 | YES | 100.0% | 17,702 | 12.60 | 0.0% | 99.4 | 0 | 0.7523 |
| `icmp_threshold` | `threshold` | `icmp` | 91 | 1.80 | 1.014 | 0.883 | YES | 100.0% | 18,224 | 12.59 | 0.0% | 99.4 | 0 | 0.4829 |
| `icmp_adaptive` | `adaptive` | `icmp` | 91 | 1.78 | 1.865 | 0.964 | YES | 100.0% | 16,690 | 12.63 | 0.0% | 99.4 | 1 | 0.3851 |
| `benign_fixed_2` | `fixed_2` | `benign` | 79 | 2.00 | N/A | N/A | N/A | N/A | 0 | 12.53 | 0.0% | 99.3 | 0 | 0.3799 |
| `benign_fixed_1` | `fixed_1` | `benign` | 159 | 1.00 | N/A | N/A | N/A | N/A | 0 | 12.64 | 0.0% | 99.4 | 0 | 0.6586 |
| `benign_threshold` | `threshold` | `benign` | 83 | 2.00 | N/A | N/A | N/A | N/A | 0 | 12.84 | 0.0% | 99.4 | 0 | 0.3990 |
| `benign_adaptive` | `adaptive` | `benign` | 87 | 1.85 | N/A | N/A | N/A | N/A | 0 | 12.74 | 0.0% | 99.4 | 0 | 0.3775 |
