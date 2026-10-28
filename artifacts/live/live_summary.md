# Phase 1.5 live validation summary

Input: /home/meetraj/ddos-attack-detection-mitigation/data/real_mininet
Runs: 13 | rows: 124283 | manifest-positive rows: 86584

## Preprocessing

Uses scripts/preprocess_kaggle.py: sorted full-Kaggle Protocol categories map ICMP=0, TCP=1, UDP=2; unknown live OTHER maps to -1; missing values are filled with 0; no scaler is fitted or applied. The 18-feature input order is pktcount, bytecount, dur, dur_nsec, tot_dur, flows, packetins, pktperflow, byteperflow, pktrate, Pairflow, Protocol, port_no, tx_bytes, rx_bytes, tx_kbps, rx_kbps, tot_kbps. The 16-feature model uses its metadata order and omits Protocol and port_no. tot_dur is passed unchanged in nanoseconds. Collector label is ignored; labels come from manifests. NaN counts before fill: {'tx_kbps': 0, 'rx_kbps': 0, 'tot_kbps': 0}

## Distribution comparison: live vs full deduplicated Kaggle dataset

| Feature | Live mean | Live median | Live p95 | Kaggle mean | Kaggle median | Kaggle p95 | Median ratio | >5x |
|---|---:|---:|---:|---:|---:|---:|---:|:---:|
| pktcount | 54.069 | 1 | 7 | 52029 | 40374 | 1.317e+05 | 4.04e+04x | YES |
| bytecount | 4776.6 | 54 | 2425 | 3.6405e+07 | 5.7975e+06 | 1.3555e+08 | 1.07e+05x | YES |
| dur | 12.528 | 10 | 20 | 328.3 | 257 | 933 | 25.7x | YES |
| dur_nsec | 4.8448e+08 | 4.8e+08 | 9.41e+08 | 4.5875e+08 | 4.14e+08 | 9.35e+08 | 1.16x | no |
| tot_dur | 1.3013e+10 | 1.0688e+10 | 2.0214e+10 | 3.2869e+11 | 2.57e+11 | 9.33e+11 | 24x | YES |
| flows | 1832 | 1914 | 3845 | 5.7617 | 5 | 11 | 383x | YES |
| packetins | 493.56 | 238 | 2706 | 5350.3 | 3028 | 18351 | 12.7x | YES |
| pktperflow | 1.5316 | 0 | 0 | 6206.7 | 8196 | 13615 | n/a (live median zero) | YES |
| byteperflow | 118.82 | 0 | 10 | 4.4267e+06 | 5.2009e+05 | 1.454e+07 | n/a (live median zero) | YES |
| pktrate | 1.0255 | 0 | 0 | 206.37 | 273 | 453 | n/a (live median zero) | YES |
| Pairflow | 0.73497 | 1 | 1 | 0.63181 | 1 | 1 | 1x | no |
| Protocol | 1.178 | 1 | 2 | 0.8708 | 1 | 2 | 1x | no |
| port_no | 4.8697 | 7 | 8 | 2.3195 | 2 | 4 | 3.5x | no |
| tx_bytes | 4.7579e+05 | 1.4172e+05 | 2.2563e+06 | 9.7066e+07 | 6.0788e+06 | 4.358e+08 | 42.9x | YES |
| rx_bytes | 4.7034e+05 | 2.2451e+05 | 1.9744e+06 | 9.6758e+07 | 1.9623e+07 | 3.7256e+08 | 87.4x | YES |
| tx_kbps | 99.207 | 30 | 368 | 1033.7 | 0 | 6286 | n/a (Kaggle median zero) | YES |
| rx_kbps | 120.55 | 107.29 | 349.54 | 1028 | 0 | 5039 | n/a (Kaggle median zero) | YES |
| tot_kbps | 219.76 | 171.09 | 639.07 | 2061.7 | 6 | 9030 | 28.5x | YES |

Pairflow share=1: live 0.7350; Kaggle 0.6318.
Protocol mix (encoded values): live {1: 0.7306, 2: 0.2288, 0: 0.0305, -1: 0.0101}; Kaggle {0: 0.4163, 1: 0.2966, 2: 0.2871}.
NaN rates before fill: live {'tx_kbps': '0.000000 (0/124283)', 'rx_kbps': '0.000000 (0/124283)', 'tot_kbps': '0.000000 (0/124283)'}; Kaggle {'tx_kbps': '0.000000 (0/99254)', 'rx_kbps': '0.005098 (506/99254)', 'tot_kbps': '0.005098 (506/99254)'}.

Median shifts over 5x: pktcount (4.04e+04x), bytecount (1.07e+05x), dur (25.7x), tot_dur (24x), flows (383x), packetins (12.7x), pktperflow (n/a (live median zero)), byteperflow (n/a (live median zero)), pktrate (n/a (live median zero)), tx_bytes (42.9x), rx_bytes (87.4x), tx_kbps (n/a (Kaggle median zero)), rx_kbps (n/a (Kaggle median zero)), tot_kbps (28.5x)

## Saved-model Kaggle held-out reproduction

The same predict() path, metadata feature order, thresholds, and preprocessed held-out dt split are used for this check.

| Model | Threshold | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|
| 18-feature LightGBM | 0.861 | 0.969825 | 0.828991 | 0.893895 | 0.008267 |
| 16-feature fallback | 0.996334 | 0.991407 | 0.714212 | 0.830285 | 0.001984 |

Phase 1 references: 18-feature metadata F1=0.894 (threshold 0.861); 16-feature robust metadata f1_tuned=0.830285.

## 18-feature LightGBM

Artifact: artifacts/kaggle/best_model.joblib | threshold 0.861 | features 18

| Scope | Mode | Precision | Recall | F1 | FPR |
|---|---|---:|---:|---:|---:|
| Overall | raw | 0.9832 | 0.0344 | 0.0665 | 0.0014 |
| icmp per-run range | raw | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| icmp_spoof per-run range | raw | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| lowrate per-run range | raw | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| mixed per-run range | raw | 0.988–0.988 | 0.044–0.044 | 0.085–0.085 | 0.002–0.002 |
| none per-run range | raw | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| slowloris per-run range | raw | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| syn per-run range | raw | 0.998–0.998 | 0.045–0.049 | 0.087–0.093 | 0.001–0.001 |
| udp per-run range | raw | 0.958–0.972 | 0.036–0.065 | 0.070–0.122 | 0.005–0.011 |
| Overall | 2-poll | 0.9980 | 0.0343 | 0.0664 | 0.0002 |
| icmp per-run range | 2-poll | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| icmp_spoof per-run range | 2-poll | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| lowrate per-run range | 2-poll | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| mixed per-run range | 2-poll | 1.000–1.000 | 0.044–0.044 | 0.084–0.084 | 0.000–0.000 |
| none per-run range | 2-poll | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| slowloris per-run range | 2-poll | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| syn per-run range | 2-poll | 1.000–1.000 | 0.045–0.048 | 0.086–0.092 | 0.000–0.000 |
| udp per-run range | 2-poll | 0.994–0.996 | 0.036–0.065 | 0.069–0.122 | 0.001–0.002 |

### Per-run metrics

| Run | Attack | Mode | Precision | Recall | F1 | FPR |
|---|---|---|---:|---:|---:|---:|
| run_01_sanity | none | raw | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_01_sanity | none | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_02_benign_steady | none | raw | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_02_benign_steady | none | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_03_benign_bursty | none | raw | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_03_benign_bursty | none | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_04_syn_flood_high | syn | raw | 0.9982 | 0.0453 | 0.0866 | 0.0013 |
| run_04_syn_flood_high | syn | 2-poll | 1.0000 | 0.0451 | 0.0863 | 0.0000 |
| run_05_syn_flood_mod | syn | raw | 0.9982 | 0.0486 | 0.0927 | 0.0012 |
| run_05_syn_flood_mod | syn | 2-poll | 1.0000 | 0.0484 | 0.0924 | 0.0000 |
| run_06_udp_flood_high | udp | raw | 0.9721 | 0.0653 | 0.1224 | 0.0106 |
| run_06_udp_flood_high | udp | 2-poll | 0.9959 | 0.0652 | 0.1223 | 0.0015 |
| run_07_udp_flood_mod | udp | raw | 0.9583 | 0.0361 | 0.0696 | 0.0054 |
| run_07_udp_flood_mod | udp | 2-poll | 0.9938 | 0.0360 | 0.0694 | 0.0008 |
| run_08_icmp_flood | icmp | raw | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_08_icmp_flood | icmp | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_09_icmp_smurf | icmp_spoof | raw | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_09_icmp_smurf | icmp_spoof | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_10_lowrate_pulsing | lowrate | raw | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_10_lowrate_pulsing | lowrate | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_11_lowrate_slowloris | slowloris | raw | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_11_lowrate_slowloris | slowloris | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_12_mixed_multi | mixed | raw | 0.9881 | 0.0442 | 0.0847 | 0.0024 |
| run_12_mixed_multi | mixed | 2-poll | 1.0000 | 0.0441 | 0.0844 | 0.0000 |
| sanity_benign | none | raw | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| sanity_benign | none | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |

## 16-feature fallback

Artifact: artifacts/kaggle/lightgbm_robust.pkl | threshold 0.996334 | features 16

| Scope | Mode | Precision | Recall | F1 | FPR |
|---|---|---:|---:|---:|---:|
| Overall | raw | 1.0000 | 0.0000 | 0.0001 | 0.0000 |
| icmp per-run range | raw | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| icmp_spoof per-run range | raw | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| lowrate per-run range | raw | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| mixed per-run range | raw | 1.000–1.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| none per-run range | raw | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| slowloris per-run range | raw | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| syn per-run range | raw | 0.000–1.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| udp per-run range | raw | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| Overall | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| icmp per-run range | 2-poll | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| icmp_spoof per-run range | 2-poll | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| lowrate per-run range | 2-poll | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| mixed per-run range | 2-poll | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| none per-run range | 2-poll | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| slowloris per-run range | 2-poll | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| syn per-run range | 2-poll | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |
| udp per-run range | 2-poll | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 | 0.000–0.000 |

### Per-run metrics

| Run | Attack | Mode | Precision | Recall | F1 | FPR |
|---|---|---|---:|---:|---:|---:|
| run_01_sanity | none | raw | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_01_sanity | none | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_02_benign_steady | none | raw | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_02_benign_steady | none | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_03_benign_bursty | none | raw | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_03_benign_bursty | none | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_04_syn_flood_high | syn | raw | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_04_syn_flood_high | syn | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_05_syn_flood_mod | syn | raw | 1.0000 | 0.0001 | 0.0002 | 0.0000 |
| run_05_syn_flood_mod | syn | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_06_udp_flood_high | udp | raw | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_06_udp_flood_high | udp | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_07_udp_flood_mod | udp | raw | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_07_udp_flood_mod | udp | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_08_icmp_flood | icmp | raw | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_08_icmp_flood | icmp | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_09_icmp_smurf | icmp_spoof | raw | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_09_icmp_smurf | icmp_spoof | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_10_lowrate_pulsing | lowrate | raw | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_10_lowrate_pulsing | lowrate | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_11_lowrate_slowloris | slowloris | raw | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_11_lowrate_slowloris | slowloris | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| run_12_mixed_multi | mixed | raw | 1.0000 | 0.0002 | 0.0003 | 0.0000 |
| run_12_mixed_multi | mixed | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| sanity_benign | none | raw | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| sanity_benign | none | 2-poll | 0.0000 | 0.0000 | 0.0000 | 0.0000 |

## Decision

Observed transfer is poor (poor means an evaluated run/mode has F1 below 0.70).
Features with median shift over 5x: pktcount, bytecount, dur, tot_dur, flows, packetins, pktperflow, byteperflow, pktrate, tx_bytes, rx_bytes, tx_kbps, rx_kbps, tot_kbps.
