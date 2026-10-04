# STAGE 4 (Extended): Deep Model Comparison

## 1. Full Metric Comparison (Synthetic vs Kaggle)

| Model | Dataset | Size (KB) | Latency (ms) | Prec | Rec | F1 | FPR | PR-AUC |
|-------|---------|-----------|--------------|------|-----|----|-----|--------|
| decision_tree | Synthetic | 3.1 | 0.323 | 1.0000 | 0.9900 | 0.9950 | 0.0000 | 0.9933 |
| decision_tree | Kaggle | 9.5 | 0.365 | 0.8535 | 0.8027 | 0.8273 | 0.0441 | 0.7330 |
| random_forest | Synthetic | 137.7 | 1.276 | 0.9796 | 0.9600 | 0.9697 | 0.0100 | 0.9987 |
| random_forest | Kaggle | 3325.2 | 2.202 | 0.8147 | 0.7813 | 0.7976 | 0.0570 | 0.9267 |
| extra_trees | Synthetic | 452.5 | 2.145 | 0.9800 | 0.9800 | 0.9800 | 0.0100 | 0.9991 |
| extra_trees | Kaggle | 9543.0 | 1.305 | 0.6576 | 0.9781 | 0.7865 | 0.1632 | 0.9691 |
| gradient_boosting | Synthetic | 553.5 | 0.480 | 1.0000 | 0.9900 | 0.9950 | 0.0000 | 0.9971 |
| gradient_boosting | Kaggle | 731.2 | 0.457 | 0.9199 | 0.7937 | 0.8521 | 0.0222 | 0.9190 |
| xgboost | Synthetic | 171.7 | 0.732 | 0.9796 | 0.9600 | 0.9697 | 0.0100 | 0.9982 |
| xgboost | Kaggle | 52.3 | 1.548 | 0.5236 | 0.9858 | 0.6839 | 0.2875 | 0.6563 |
| lightgbm | Synthetic | 129.4 | 0.868 | 0.9794 | 0.9500 | 0.9645 | 0.0100 | 0.9984 |
| lightgbm | Kaggle | 169.2 | 0.844 | 0.8701 | 0.8290 | 0.8490 | 0.0397 | 0.9579 |
| knn | Synthetic | 121.7 | 1.122 | 0.9802 | 0.9900 | 0.9851 | 0.0100 | 0.9887 |
| knn | Kaggle | 9562.6 | 1.591 | 0.6092 | 0.9071 | 0.7289 | 0.1865 | 0.6318 |
| naive_bayes | Synthetic | 1.3 | 0.438 | 0.4758 | 0.5900 | 0.5268 | 0.3250 | 0.6380 |
| naive_bayes | Kaggle | 1.9 | 0.461 | 0.2894 | 0.3142 | 0.3013 | 0.2473 | 0.2906 |
| logreg | Synthetic | 1.8 | 0.406 | 0.9694 | 0.9500 | 0.9596 | 0.0150 | 0.9968 |
| logreg | Kaggle | 2.4 | 0.419 | 0.5004 | 0.6928 | 0.5811 | 0.2217 | 0.5841 |
| isolation_forest | Synthetic | 724.9 | N/A | 0.8899 | 0.9700 | 0.9282 | 0.0600 | N/A |
| isolation_forest | Kaggle | 663.9 | N/A | 0.3134 | 0.2412 | 0.2726 | 0.1693 | N/A |

## 2. Feature Importance (Top 3 Models per Dataset)

### Synthetic Dataset (Top 3)
**gradient_boosting**:
- asym_flow_ratio: 0.6422
- syn_ratio: 0.3352
- packet_count: 0.0153
- src_ip_entropy: 0.0066
- byte_count: 0.0007

**decision_tree**:
- asym_flow_ratio: 0.6414
- syn_ratio: 0.3352
- packet_count: 0.0145
- src_ip_entropy: 0.0089
- byte_count: 0.0000

**random_forest**:
- asym_flow_ratio: 0.3893
- syn_ratio: 0.2940
- src_ip_entropy: 0.2112
- byte_count: 0.0656
- packet_count: 0.0399

### Kaggle Dataset (Top 3)
**gradient_boosting**:
- bytecount: 0.3729
- byteperflow: 0.3636
- packetins: 0.1705
- pktperflow: 0.0740

**lightgbm**:
- packetins: 563.0000
- pktperflow: 228.0000
- byteperflow: 215.0000
- pktcount: 168.0000
- bytecount: 154.0000
- flows: 62.0000
- Protocol: 42.0000
- dur_nsec: 31.0000
- dur: 20.0000
- pktrate: 14.0000
- tot_dur: 2.0000
- tx_bytes: 1.0000

**decision_tree**:
- bytecount: 0.3775
- byteperflow: 0.3634
- packetins: 0.1583
- pktperflow: 0.0802


## 3. Cross-Dataset Testing (Common Mappable Features)

Out of the schemas, only **2 features** represent the exact same semantic meaning and are available in both datasets: `packet_count` (mapped to `pktcount`) and `byte_count` (mapped to `bytecount`).

We trained an isolated Decision Tree on these two common features for both datasets, and evaluated them against each other:

| Training Data | Evaluation Data | Mapped Features | F1 Score |
|---------------|-----------------|-----------------|----------|
| Synthetic | Kaggle | `packet_count`, `byte_count` | 0.4131 |
| Kaggle | Synthetic | `pktcount`, `bytecount` | 0.4512 |

**Conclusion:** Feature semantics differ between datasets, so the transfer test was not meaningful. While cross-evaluation is physically possible by mapping these two features, the F1 scores drop significantly. This implies the volumetric distributions of 'attacks' and 'benign' traffic are very different between the two networks. The synthetic dataset generated very specific box-like boundaries for byte/packet ratios, while the Kaggle dataset relies on completely different thresholds. 
