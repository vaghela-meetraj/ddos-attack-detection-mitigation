# STAGE 4: Cross-Dataset Comparison & Analysis

*(Note: SVM and MLP were excluded from this analysis due to severe hardware/runtime constraints on the 64k-row dataset)*

## 1. Side-by-Side F1 Score Comparison

| Model | Synthetic F1 | Kaggle F1 | Difference |
|-------|--------------|-----------|------------|
| random_forest | 0.9697 | 0.7976 | -0.1721 |
| logreg | 0.9596 | 0.5811 | -0.3785 |
| decision_tree | 0.9950 | 0.8273 | -0.1676 |
| extra_trees | 0.9800 | 0.7865 | -0.1935 |
| gradient_boosting | 0.9950 | 0.8521 | -0.1429 |
| xgboost | 0.9697 | 0.6839 | -0.2858 |
| lightgbm | 0.9645 | 0.8490 | -0.1154 |
| knn | 0.9851 | 0.7289 | -0.2562 |
| naive_bayes | 0.5268 | 0.3013 | -0.2255 |
| isolation_forest | 0.9282 | 0.2726 | -0.6556 |

## 2. Feature Importance (Kaggle Dataset)

We extracted the feature importances from the best performing Kaggle model (**Gradient Boosting**):

| Feature | Importance |
|---------|------------|
| bytecount | 0.3729 |
| byteperflow | 0.3636 |
| packetins | 0.1705 |
| pktperflow | 0.0740 |
| pktcount | 0.0092 |
| Protocol | 0.0055 |
| pktrate | 0.0035 |
| tot_dur | 0.0003 |
| dur | 0.0003 |
| flows | 0.0001 |
| Pairflow | 0.0001 |
| dur_nsec | 0.0000 |
| rx_bytes | 0.0000 |
| tot_kbps | 0.0000 |
| tx_bytes | 0.0000 |
| tx_kbps | 0.0000 |
| rx_kbps | 0.0000 |
| port_no | 0.0000 |

## 3. Cross-Dataset Testing & Schema Compatibility

We attempted to evaluate the best Synthetic model directly on the Kaggle dataset to test generalization.

**Result: INCOMPATIBLE SCHEMAS (EXPECTED FAILURE)**

```python
ValueError: The feature names should match those that were passed during fit.
Feature names unseen at fit time:
- Pairflow
- Protocol
- bytecount
- byteperflow
- dur
- ...
Feature names seen at fit time, yet now missing:
- asym_flow_ratio
- byte_count
- packet_count
- src_ip_entropy
- syn_ratio

```

**Analysis:** The Synthetic dataset was engineered using 5 highly specific Deep Packet Inspection (DPI) window features (e.g., `src_ip_entropy`, `syn_ratio`). The Kaggle dataset uses 18 standard OpenFlow controller statistics (e.g., `packetins`, `tx_bytes`). 

Because the feature spaces are entirely disjoint, a model trained on one dataset cannot be mathematically evaluated on the other. This proves that an SDN DDoS mitigation system **must explicitly define its capability constraint (OpenFlow polling vs. DPI sniffing)** before a model architecture can be standardized.
