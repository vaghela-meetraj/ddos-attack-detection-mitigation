# Dataset Validation Report

## Overview
A synthetic dataset of 2000 windows was generated simulating both benign and attack traffic profiles. The features generated were designed to have significant overlaps between benign events (like flash crowds) and attacks (like SYN floods) so that no single feature could easily separate the classes with >95% accuracy.

## Class Balance
* **Attack (1):** 1184 records (59.2%)
* **Benign (0):** 816 records (40.8%)

## Per-Profile Counts
| Profile Type | Count | Label |
|--------------|-------|-------|
| udp_flood    | 426   | 1     |
| flash_crowd  | 420   | 0     |
| benign       | 396   | 0     |
| syn_flood    | 392   | 1     |
| slowloris    | 366   | 1     |

## Best Single-Feature Accuracies
We tested 100 possible thresholds for every feature to see how well they could separate benign traffic from attack traffic on their own.

* **syn_ratio**: 80.40%
* **asym_flow_ratio**: 79.00%
* **src_ip_entropy**: 77.75%
* **packet_count**: 59.75%
* **byte_count**: 59.20%

### Conclusion
**SUCCESS:** No single feature exceeded the 95% accuracy limit. The dataset is sufficiently complex and will require the ML model to learn multi-dimensional relationships to achieve high performance.
