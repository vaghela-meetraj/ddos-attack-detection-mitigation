# Adaptive SDN Monitoring Plan

## Goal
Compare fixed, utilization-threshold, and rule-based adaptive polling on the same Mininet congestion scenarios. Report the overhead/latency tradeoff without assuming the adaptive policy wins.

## Network and routes
Six OpenFlow 1.3 switches form two paths: primary s1-s2-s3-s6 and unused alternate s1-s4-s5-s6. Hosts h1/h2 attach to s1; h3/h4 attach to s6. Every link uses TCLink at 10 Mbit/s and 2 ms. OVS uses secure fail mode. The Ryu app installs proactive IPv4 destination rules for h1<->h3 and h2<->h4 on the primary path only; Mininet installs static ARP. No learning switch, flooding, or rerouting.

## Monitoring strategies
- Fixed: T = 0.5, 1, or 2 seconds.
- Threshold: 2 seconds normally; 0.5 seconds at utilization >= 60%; return to 2 seconds after three consecutive polls below 50%.
- Adaptive: score = min(1, 0.5*util + 0.25*abs_slope + 0.25*positive_slope), with normalized terms and EWMA alpha 0.5. Next interval is clamp(2*(1-score), 0.25, 2) seconds. Constants may change only during smoke runs.

## Ground truth and measurements
Offered-load onset is the scheduled time the bottleneck s2-s3 reaches 80% of 10 Mbit/s. Detection is the first Ryu poll measuring >=80%; latency is detection minus onset. Stable runs have no congestion onset. Record earlier detections and misses separately. An independent sampler reads s2's bottleneck interface TX bytes every 100 ms. Record per-switch FlowStats/PortStats request and reply counts and Ryu process CPU seconds per run. Traffic lasts 60 seconds: stable 3 Mbit/s; burst 3 Mbit/s background plus 7 Mbit/s from t=20 to 30; ramp 1 to 10 Mbit/s over 40 seconds then hold. Ping h2->h4 runs throughout.

## Gates and experiments
First verify primary-path ping and installed flows. Run three burst smoke tests (fixed 1s, threshold, adaptive) and compare Ryu utilization to the 100 ms sampler; fixed detection latency should be within one poll plus reply delay. Run and save the demo after the smoke gate. Tier 2 is 3 repeats per cell: burst, ramp, stable; each pattern uses fixed 0.5/1/2s, threshold, adaptive. Resume only complete manifest+CSV runs; log failures and never tune on Tier 2 data. Rerouting and Tier 3 sweeps are out of scope unless explicitly approved.

## Deliverables
PLAN.md, Ryu app, Mininet runner and sampler, pure-logic pytest tests, resumable experiment outputs, per-stage LOG.md, and a self-contained morning_kit with faculty summary, results, demo output, plots, and talking points.
