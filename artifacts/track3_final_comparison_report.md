# Track 3 Final Comparison & Validation Report (Detection-Only vs. Mitigation-Enabled)

This report validates and summarizes the two separate 16-run IoT evaluation datasets (`fixed_2`, `fixed_1`, `threshold`, `adaptive` × `syn`, `udp`, `icmp`, `benign`) generated with LightGBM (`threshold = 0.500`):
- **Detection-Only (`DROP` disabled):** `artifacts/iot_adaptive_detection_only/`
- **Mitigation-Enabled (`DROP` active):** `artifacts/iot_adaptive_v2/`

---

## 1. Data Validation Checks
- **Raw Obs Verification:** For all `32/32` runs (`16` detection-only + `16` mitigation-enabled), the exact row count of `flow_predictions.csv` matches `controller_summary.json["predictions_logged"]` (`obs_matches_controller_summary = True`), confirming `Raw Eval Obs` represents actual LightGBM evaluations (post-guard) and excludes every guard-skipped row.
- **Unique-Flow Deduplication Unit:** Uses `(run_id, attack_scenario, src_ip, dst_ip, protocol, src_port, dst_port)` with `max(prediction_probability)` and `max(ground_truth)` across polls, isolating every run and scenario without merging independent experiments.

---

## 2. Detection-Only Classification Metrics (`artifacts/iot_adaptive_detection_only/`)

### A. Unique-Flow Metrics (Max-Confidence per `(run_id, scenario, 5-tuple)`)
| Strategy | Runs | Unique Flows | Benign Flows | TP | FP | TN | FN | Accuracy | Precision | Recall | F1-score | FPR | FPR 95% Wilson CI |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `fixed_2` | 4 | 3,905 | 50 | 3,855 | 0 | 50 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | [0.0000, 0.0714] |
| `fixed_1` | 4 | 4,749 | 50 | 4,699 | 0 | 50 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | [0.0000, 0.0714] |
| `threshold` | 4 | 5,555 | 48 | 5,507 | 3 | 45 | 0 | 0.9995 | 0.9995 | 1.0000 | 0.9997 | 0.0625 | [0.0215, 0.1684] |
| `adaptive` | 4 | 5,632 | 50 | 5,582 | 5 | 45 | 0 | 0.9991 | 0.9991 | 1.0000 | 0.9996 | 0.1000 | [0.0435, 0.2136] |

### B. Per-Observation Metrics (Raw LightGBM Evaluations across Polls)
Because `ground_truth = 1` strictly covers `15.0 <= elapsed_sec <= 35.0`, lingering unmitigated attacker OVS entries remaining in the switch flow table at `t = 35.1..40.0 s` (`idle_timeout = 20 s`) evaluate as `ground_truth = 0` per observation. We therefore report both total `FP` and its split into **Post-35s Attacker Entries** vs **True Benign Host FPs**:

| Strategy | Raw Eval Obs | TP | FP (Total) | FP (Post-35s Attacker) | FP (True Benign) | TN | FN | Accuracy | Precision | Recall | F1-score | FPR (Total) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `fixed_2` | 37,336 | 34,739 | 1,821 | 1,821 | 0 | 776 | 0 | 0.9512 | 0.9502 | 1.0000 | 0.9745 | 0.7012 |
| `fixed_1` | 94,676 | 84,712 | 8,397 | 8,397 | 0 | 1,564 | 3 | 0.9113 | 0.9098 | 1.0000 | 0.9528 | 0.8430 |
| `threshold` | 188,243 | 170,662 | 16,020 | 16,011 | 9 | 1,561 | 0 | 0.9149 | 0.9142 | 1.0000 | 0.9552 | 0.9112 |
| `adaptive` | 105,466 | 93,994 | 9,894 | 9,884 | 10 | 1,578 | 0 | 0.9062 | 0.9048 | 1.0000 | 0.9500 | 0.8624 |

---

## 3. Mitigation-Enabled Classification & Operational Summary (`artifacts/iot_adaptive_v2/`)

### A. Unique-Flow Metrics (Max-Confidence per `(run_id, scenario, 5-tuple)`)
| Strategy | Runs | Unique Flows | Benign Flows | TP | FP | TN | FN | Accuracy | Precision | Recall | F1-score | FPR | FPR 95% Wilson CI |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `fixed_2` | 4 | 51 | 48 | 3 | 0 | 48 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | [0.0000, 0.0741] |
| `fixed_1` | 4 | 57 | 48 | 3 | 0 | 48 | 6 | 0.8947 | 1.0000 | 0.3333 | 0.5000 | 0.0000 | [0.0000, 0.0741] |
| `threshold` | 4 | 51 | 48 | 3 | 0 | 48 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | [0.0000, 0.0741] |
| `adaptive` | 4 | 51 | 48 | 3 | 2 | 46 | 0 | 0.9608 | 0.6000 | 1.0000 | 0.7500 | 0.0417 | [0.0115, 0.1398] |

### B. Per-Observation Metrics (Mitigation-Enabled)
| Strategy | Raw Eval Obs | TP | FP (Total) | FP (Post-35s Attacker) | FP (True Benign) | TN | FN | Accuracy | Precision | Recall | F1-score | FPR |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `fixed_2` | 796 | 3 | 0 | 0 | 0 | 793 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| `fixed_1` | 1,600 | 3 | 0 | 0 | 0 | 1,590 | 7 | 0.9956 | 1.0000 | 0.3000 | 0.4615 | 0.0000 |
| `threshold` | 885 | 3 | 0 | 0 | 0 | 882 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| `adaptive` | 863 | 3 | 2 | 0 | 2 | 858 | 0 | 0.9977 | 0.6000 | 1.0000 | 0.7500 | 0.0023 |

*(In all 12/12 attack runs of `iot_adaptive_v2`, `Blocked = YES`, `Attacker Loss = 100.0%`, `Sensor Throughput = 99.4–99.5 kbps`, and `Sensor Loss = 0.0%` in 15/16 runs [`2.5%` in `syn_fixed_2`].)*

---

## 4. Pre-ML Guard Skip Audit (`skip_reason` & `ground_truth`)

### Detection-Only Totals by Strategy & Scenario
| Strategy | Scenario | Non-IP (`GT=0`) | Protected IP (`GT=0`) | Already Blocked | Volumetric Guard |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `fixed_2` | `benign` / `icmp` / `syn` / `udp` | 79 / 106 / 120 / 99 (**404**) | 208 / 214 / 10,234 / 220 (**10,876**) | **0** | 14 / 11 / 979 / 1,037 (**2,041**) |
| `fixed_1` | `benign` / `icmp` / `syn` / `udp` | 103 / 122 / 268 / 171 (**664**) | 408 / 436 / 37,441 / 433 (**38,718**) | **0** | 17 / 18 / 891 / 127 (**1,053**) |
| `threshold` | `benign` / `icmp` / `syn` / `udp` | 79 / 245 / 204 / 412 (**940**) | 200 / 537 / 87,672 / 533 (**88,942**) | **0** | 11 / 17 / 1,820 / 2,179 (**4,027**) |
| `adaptive` | `benign` / `icmp` / `syn` / `udp` | 43 / 108 / 94 / 135 (**380**) | 222 / 331 / 45,199 / 322 (**46,074**) | **0** | 5 / 12 / 832 / 1,537 (**2,386**) |

**Malicious Flow Skip Analysis (`protected_ip` vs `volumetric_guard`):**
1. **`protected_ip`: `0` malicious flows (`GT = 1`) skipped.** `PROTECTED_IPS` (`10.0.0.100`, `127.0.0.1`, `0.0.0.0`) is strictly disjoint from attacker IPs (`10.0.0.11`, `10.0.0.12`, `10.0.0.13`). The large `syn` counts (`10,234–87,672`) are server SYN-ACK reverse reply flows (`src_ip = 10.0.0.100`).
2. **`non_ip`: `0` malicious IPv4 flows (`GT = 1`) skipped.** Non-IP entries lack `ipv4_src`/`ipv4_dst` and do not carry `ground_truth = 1`.
3. **`volumetric_guard` (Disclosure of Logging Granularity):** `ddos_detector.py` logged `volumetric_guard` only as a per-run aggregate counter without per-skipped-row `ground_truth` labels, so an exact `GT = 1` vs `GT = 0` split cannot be reconstructed retroactively from saved files. However, comparing `benign`/`icmp` (`5–18` skips/run) against `syn`/`udp` (`127–2,179` skips/run) shows **`~110–2,160` excess skips** in random-port `syn`/`udp` flood scenarios, proving low-packet-count (`pktcount < 5`, `pktrate < 15`, `tot_kbps < 20.0`) flows from the attacker flood runs were filtered by `volumetric_guard`.

---

## 5. Benign Sample Size Sufficiency for FPR Comparison
- **Observed sample sizes:** Only **`48–50` unique benign 5-tuples** per strategy (`~12` per run, ~1% of total unique flows vs `3,855–5,582` attack 5-tuples).
- **Statistical limitation:** At `n = 48–50`, each single false positive shifts FPR by **`~2.0%` (`0.020`)**, and 95% Wilson confidence intervals overlap substantially across strategies (`[0.0000, 0.0714]` for `0/50` vs `[0.0215, 0.1684]` for `3/48` vs `[0.0435, 0.2136]` for `5/50`).
- **Conclusion:** The current benign sample size (`n = 48–50`) is **underpowered for fine-grained statistical FPR ranking** between strategies and should be explicitly reported with Wilson CIs (or expanded in future work with longer/more diverse benign traffic and `N >= 3` repeats).
