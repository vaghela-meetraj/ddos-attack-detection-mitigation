# Synthetic data requirements
- Simulate IoT-like benign traffic: sensors (periodic small MQTT/CoAP/UDP), cameras (steady high bitrate),
  smart-home bursts, DNS, HTTP, plus FLASH-CROWD benign events (high rate, many sources) as hard negatives.
- Attacks: TCP SYN flood, UDP flood, ICMP flood, HTTP flood, low-and-slow/low-rate, pulsing attack,
  spoofed-source vs fixed-source, and mixed (benign + attack at the same time).
- Generate by simulating packet-level traffic per window (not by sampling features from independent gaussians).
  Derive features via feature_utils.compute_features so correlations are realistic.
- Add noise, overlapping ranges, varied intensities (attack rate 5%–100% of link), varied number of bots (1–500),
  varied topology sizes (5–100 IoT devices), label noise ≤0.5%.
- ≥ 200k windows, class balance ~70/30 benign/attack, plus a test-only imbalanced set (95/5).
- Each row has run_id and scenario_id; attack types are held out for generalization tests.
- Output: data/raw/dataset.csv + data/raw/dataset_report.md (stats, class balance, per-type counts).
- validate_dataset.py must check: no NaN/inf, schema match, no duplicate leakage, and that
  a trivial single-feature threshold does NOT reach >95% (proves it's not too easy).