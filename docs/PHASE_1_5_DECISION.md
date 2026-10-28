# Phase 1.5 decision: model transfer

**Decision: neither saved model transfers adequately to the live Mininet data.** Across 12 matrix runs plus the benign sanity run (124,283 rows), the 18-feature model reached F1 0.0665 raw and 0.0664 with 2-poll smoothing. The 16-feature model reached F1 0.0001 raw and 0.0000 smoothed. Benign-run false-positive rate was 0 for both. Do not deploy either model based on this validation.

## Pipeline check

validate_live.py imports the same preprocess_frame function used by the Kaggle preparation script: known Protocol values are ordinal-coded with sorted full-dataset categories (ICMP=0, TCP=1, UDP=2), missing values are filled with 0, and numeric features are not scaled. Unknown live OTHER is encoded as -1. Predictions use each artifact's metadata feature order and threshold. The full model's 18 ordered columns are recorded in artifacts/live/live_summary.md; the 16-feature artifact omits Protocol and port_no. tot_dur passes through unchanged in nanoseconds. The CSV label is ignored; manifests supply live truth. The rx_kbps and tot_kbps NaNs in Kaggle are filled with 0; live has none.

Using this same validator prediction path on the repository's ordered dt held-out Kaggle split reproduced Phase 1: 18-feature F1 0.893895 at threshold 0.861 (metadata 0.894); 16-feature F1 0.830285 at threshold 0.996334 (metadata 0.830285). This argues against a general model-loading, feature-order, or inference-code failure.

## Evidence for distribution shift

Compared with the full deduplicated Kaggle CSV, live medians are lower for pktcount (1 vs 40,374; 40,374x), bytecount (54 vs 5,797,500; 107,362x), dur (10 vs 257; 25.7x), tot_dur (10.688e9 vs 257e9 ns; 24x), tx_bytes (141,720 vs 6,078,800; 42.9x), and rx_bytes (224,510 vs 19,623,000; 87.4x). flows and packetins medians are 1,914 vs 5 (383x) and 238 vs 3,028 (12.7x). Live pktperflow, byteperflow, and pktrate medians are zero while Kaggle medians are positive. Kaggle tx_kbps and rx_kbps medians are zero while live medians are 30 and 107.29; ratios with a zero median are undefined and are marked that way in the summary. tot_kbps median is 171.09 live vs 6 Kaggle (28.5x).

Pairflow is not a zero-valued blocker: share of 1 is 0.735 live vs 0.632 Kaggle. Protocol mix does shift: live is TCP 73.06%, UDP 22.88%, ICMP 3.05%, OTHER 1.01%; Kaggle is ICMP 41.63%, TCP 29.66%, UDP 28.71%. Median port_no is 7 live vs 2 Kaggle (3.5x). Kaggle has 506/99,254 NaNs each in rx_kbps and tot_kbps (0.5098%); live has 0/124,283 NaNs in all three kbps fields.

## Detection by attack type and limits

The 18-feature model's raw recall ranges are SYN 0.045–0.049, UDP 0.036–0.065, mixed 0.044; ICMP flood, ICMP spoof, low-rate pulse, and slowloris are all 0. 2-poll smoothing leaves recall nearly unchanged. The 16-feature model has effectively zero recall across attack types; its isolated near-zero SYN/mixed hits disappear after smoothing. Both models have 0 false positives on benign runs, but that does not offset the missed attacks.

The feature shifts are strong evidence of live/offline distribution mismatch and are the most plausible explanation for the failures; this comparison does not establish which upstream collector or dataset semantics cause each shift. The validation covers 12 runs, one topology, and one Mininet/Ryu setup. Next, audit how Kaggle features were aggregated against the collector's definitions, especially counters, rates, flows, and Protocol mix; then evaluate any corrected feature contract on scenario-separated data before retraining or recalibrating thresholds.
