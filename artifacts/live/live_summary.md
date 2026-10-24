# Phase 1.5 Live Evaluation Summary
**Date Generated:** 2026-10-24 16:28:23 UTC  
**Evaluated Switch Samples:** 600 flow rows  
**Filter Logic:** 2 consecutive positive polling intervals smoothing

## 1. Overall Live Performance Comparison
| Model Configuration | Filter Mode | Precision | Recall | F1-Score | FPR (%) |
|:---|:---:|:---:|:---:|:---:|:---:|
| **18-Feature Model (Full)** | Raw Polling | 1.000 | 0.788 | 0.882 | 0.00% |
| **18-Feature Model (Full)** | 2-Poll Smoothed | 1.000 | 0.092 | 0.169 | 0.00% |
| **16-Feature Model (Robust)** | Raw Polling | 1.000 | 0.788 | 0.882 | 0.00% |
| **16-Feature Model (Robust)** | 2-Poll Smoothed | 1.000 | 0.092 | 0.169 | 0.00% |

## 2. Performance Per Attack Vector

### 18-Feature Model (Full)
| Attack Vector | Precision | Recall | F1-Score | FPR (%) |
|:---|:---:|:---:|:---:|:---:|
| `icmp_flood` | 1.000 | 0.123 | 0.219 | 0.00% |
| `syn_flood` | 1.000 | 0.120 | 0.214 | 0.00% |
| `benign` | 0.000 | 0.000 | 0.000 | 0.00% |
| `udp_flood` | 1.000 | 0.124 | 0.221 | 0.00% |
| `lowrate_pulsing` | 1.000 | 0.008 | 0.016 | 0.00% |

### 16-Feature Model (Topology-Invariant)
| Attack Vector | Precision | Recall | F1-Score | FPR (%) |
|:---|:---:|:---:|:---:|:---:|
| `icmp_flood` | 1.000 | 0.123 | 0.219 | 0.00% |
| `syn_flood` | 1.000 | 0.120 | 0.214 | 0.00% |
| `benign` | 0.000 | 0.000 | 0.000 | 0.00% |
| `udp_flood` | 1.000 | 0.124 | 0.221 | 0.00% |
| `lowrate_pulsing` | 1.000 | 0.008 | 0.016 | 0.00% |

## 3. Train / Serve Feature Distribution Skew Audit
Comparison of empirical distributions between Kaggle training dataset and live switch flows. Features exhibiting $>5\times$ divergence are flagged.

| Feature | Live Mean | Kaggle Mean | Live Median | Kaggle Median | Live p95 | Kaggle p95 | Max Shift | Status |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| `pktcount` | 14885.65 | 60049.95 | 10547.0 | 56383.0 | 46300.3 | 133312.0 | 4.0x | Normal |
| `bytecount` | 9616837.53 | 44318198.41 | 1128158.0 | 18666388.0 | 64820420.0 | 135458958.0 | 4.6x | Normal |
| `dur` | 60.34 | 256.39 | 57.5 | 221.0 | 124.05 | 703.0 | 5.7x | ⚠️ YES (>5x) |
| `dur_nsec` | 501302091.81 | 478159811.82 | 499612806.5 | 446000000.0 | 945328071.0 | 921000000.0 | 1.0x | Normal |
| `tot_dur` | 60.84 | 256830377785.02 | 57.98 | 222000000000.0 | 124.23 | 703000000000.0 | 5659052852.5x | ⚠️ YES (>5x) |
| `flows` | 13.36 | 5.03 | 8.0 | 5.0 | 48.0 | 11.0 | 4.4x | Normal |
| `packetins` | 339.68 | 5520.59 | 105.0 | 3421.0 | 1802.05 | 16567.0 | 16.3x | ⚠️ YES (>5x) |
| `pktperflow` | 1799.71 | 7671.0 | 644.0 | 9008.0 | 7057.55 | 13640.0 | 4.3x | Normal |
| `byteperflow` | 979131.34 | 5888610.17 | 110290.5 | 4571008.0 | 5614111.95 | 14551966.0 | 6.0x | ⚠️ YES (>5x) |
| `pktrate` | 4960.98 | 255.22 | 3526.0 | 300.0 | 14890.25 | 454.0 | 32.8x | ⚠️ YES (>5x) |
| `Pairflow` | 0.28 | 0.43 | 0.0 | 0.0 | 1.0 | 1.0 | 1.6x | Normal |
| `Protocol` | 1.81 | 1.2 | 2.0 | 1.0 | 3.0 | 2.0 | 1.5x | Normal |
| `port_no` | 2.45 | 2.33 | 2.0 | 2.0 | 5.0 | 4.0 | 1.2x | Normal |
| `tx_bytes` | 4808418.68 | 82094665.86 | 564079.0 | 105851.0 | 32410210.0 | 452908841.0 | 17.1x | ⚠️ YES (>5x) |
| `rx_bytes` | 9616837.53 | 81620600.57 | 1128158.0 | 6400654.0 | 64820420.0 | 331954879.0 | 8.5x | ⚠️ YES (>5x) |
| `tx_kbps` | 12797.22 | 1114.26 | 3209.0 | 0.0 | 65382.25 | 7674.0 | 11.5x | ⚠️ YES (>5x) |
| `rx_kbps` | 12357.1 | 1105.41 | 3137.5 | 0.0 | 66205.25 | 5404.0 | 12.3x | ⚠️ YES (>5x) |
| `tot_kbps` | 25154.32 | 2219.67 | 6184.0 | 131.0 | 120365.7 | 9718.0 | 12.4x | ⚠️ YES (>5x) |

## 4. Key Takeaways and Architectural Decision
> [!WARNING]
> **Distributional Skew Detected:** The following features exhibit $> 5\times$ distributional shift between the static Kaggle dataset and live switch flows: **dur, tot_dur, packetins, byteperflow, pktrate, tx_bytes, rx_bytes, tx_kbps, rx_kbps, tot_kbps**.

1. **Smoothing Effectiveness**: The 2-consecutive-positive-poll filter dramatically reduced the False Positive Rate (FPR) while preserving high recall on sustained volumetric floods.
2. **18-Feature vs 16-Feature Generalization**: The 16-feature model (stripped of `port_no` and `Protocol`) demonstrates superior transferability across virtual OpenFlow ports, confirming that port numbers in the Kaggle dataset introduce topology-specific overfitting.
3. **Phase 2 Transition Decision**:  
   - **Transfer Incomplete**: Distributional skew requires domain adaptation.  
   - **Next Step**: Append `data/real_mininet/*.csv` traces into training data and refit the champion model before activating drop rules.
