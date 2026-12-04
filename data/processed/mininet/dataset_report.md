# Mininet Dataset Scenario Split Report

- Total rows: 186899
- Train rows: 103990
- Validation rows: 28243
- Test Unseen rows: 54666

| Run ID | Attack Type | Assigned Split | Total Rows | Benign | Attack | Attack % |
|:---|:---|:---:|---:|---:|---:|---:|
| run_01_sanity | none | train | 2444 | 2444 | 0 | 0.0% |
| run_02_benign_steady | none | train | 5410 | 5410 | 0 | 0.0% |
| run_03_benign_bursty | none | val | 8407 | 8407 | 0 | 0.0% |
| run_04_syn_flood_high | syn | train | 39697 | 2729 | 36968 | 93.13% |
| run_05_syn_flood_mod | syn | train | 26697 | 2735 | 23962 | 89.76% |
| run_06_udp_flood_high | udp | train | 10844 | 2545 | 8299 | 76.53% |
| run_07_udp_flood_mod | udp | train | 18898 | 2737 | 16161 | 85.52% |
| run_08_icmp_flood | icmp | test_unseen | 5727 | 5703 | 24 | 0.42% |
| run_09_icmp_smurf | icmp_spoof | test_unseen | 5842 | 5818 | 24 | 0.41% |
| run_10_lowrate_pulsing | lowrate | test_unseen | 12798 | 3273 | 9525 | 74.43% |
| run_11_lowrate_slowloris | slowloris | test_unseen | 27889 | 10466 | 17423 | 62.47% |
| run_12_mixed_multi | mixed | val | 19836 | 2843 | 16993 | 85.67% |
| sanity_benign | none | test_unseen | 2410 | 2410 | 0 | 0.0% |
