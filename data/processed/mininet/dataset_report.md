# Mininet Dataset Scenario Split Report

- Total rows: 124283
- Train rows: 56340
- Validation rows: 17351
- Test Unseen rows: 50592

| Run ID | Attack Type | Assigned Split | Total Rows | Benign | Attack | Attack % |
|:---|:---|:---:|---:|---:|---:|---:|
| run_01_sanity | none | train | 652 | 652 | 0 | 0.0% |
| run_02_benign_steady | none | train | 1372 | 1372 | 0 | 0.0% |
| run_03_benign_bursty | none | val | 1332 | 1332 | 0 | 0.0% |
| run_04_syn_flood_high | syn | train | 13134 | 788 | 12346 | 94.0% |
| run_05_syn_flood_mod | syn | train | 12067 | 858 | 11209 | 92.89% |
| run_06_udp_flood_high | udp | train | 17583 | 2650 | 14933 | 84.93% |
| run_07_udp_flood_mod | udp | train | 11532 | 2610 | 8922 | 77.37% |
| run_08_icmp_flood | icmp | test_unseen | 5572 | 5548 | 24 | 0.43% |
| run_09_icmp_smurf | icmp_spoof | test_unseen | 2593 | 2587 | 6 | 0.23% |
| run_10_lowrate_pulsing | lowrate | test_unseen | 12441 | 3217 | 9224 | 74.14% |
| run_11_lowrate_slowloris | slowloris | test_unseen | 27622 | 10815 | 16807 | 60.85% |
| run_12_mixed_multi | mixed | val | 16019 | 2906 | 13113 | 81.86% |
| sanity_benign | none | test_unseen | 2364 | 2364 | 0 | 0.0% |
