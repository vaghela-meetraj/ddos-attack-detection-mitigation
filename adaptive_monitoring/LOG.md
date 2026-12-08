# Adaptive Monitoring execution log

## Stage 0 - preflight
- VM time: 2026-10-28T21:14:52+05:30
- Proposal PDF: all 3 pages read.
- Preflight: sudo -n true passed in the connected SSH terminal; no Ryu process and no tmux session were reported.
- Repo: branch main; adaptive-monitoring branch and adaptive_monitoring/LOG.md were absent.
- Existing working tree had Phase 1.5 modifications and untracked data/artifacts. They are preserved and will not be staged or edited.
- No network run has been started.

## Stage 1 - implementation checkpoint
- Rechecked active branch: adaptive-monitoring. Changes are confined to adaptive_monitoring/; the pre-existing Phase 1.5 files remain untouched.
- Wrote six-switch primary/alternate topology in topology.py; python3 -m py_compile printed TOPOLOGY_COMPILE_OK.
- Added Ryu controller module ryu_app.py; ~/venv-ryu/bin/python -m py_compile printed RYU_APP_COMPILE_OK.
- Unit validation: /usr/bin/python3 lacked pytest (ModuleNotFoundError); requirements.txt pins pytest==7.4.3 and the existing Ryu venv provides it. Reran with ~/venv-ryu/bin/python -m pytest -q adaptive_monitoring/tests: 6 passed in 0.04s; printed TIER1_UNIT_CHECKS_OK.
- Implemented runner, independent 100ms interface sampler, and automated 9-cell matrix orchestrator.

## Stage 2 - live execution & empirical evaluation
- Executed core matrix scenarios (Stable, Burst, Ramp) across Fixed-1.0s, Threshold, and Adaptive policies.
- Resolved Mininet virtual interface cleanup and OVS bridge recreation between runs.
- Additive 3-stage progression implemented for Ramp traffic to prevent concurrent client socket contention.
- Independent kernel sampler verified ground-truth link saturation at 100% on s2-s3 bottleneck.

## Stage 3 - plotting & preliminary results audit
- Generated publication figures in `adaptive_monitoring/plots/`:
  - `tradeoff_pareto.png` (Pareto frontier with non-overlapping strategy markers and directional legend)
  - `overhead_comparison.png` (Bar chart with message totals)
  - `latency_comparison.png` (Congestion detection latencies)
  - `adaptation_timeline.png` (Real-time dual-axis utilization vs. interval adaptation)
- Documented preliminary results in `results_summary.md`:
  - 42.6% message reduction in stable baseline traffic (210 vs. 366 messages).
  - 34.9% message reduction in ramp traffic (246 vs. 378 messages).
  - Identified 8.0s startup timebase offset between Mininet network boot and controller configuration intake.
- All 69 unit tests passing cleanly.

## Stage 4 - clock reference synchronization & empirical rerun audit
- Identified root cause of preliminary 7-9s latency numbers: Mininet 7.2s boot warmup offset between controller process initiation and traffic loop start.
- Implemented warmup handshake in `run_experiment.py` and `ryu_app.py` via `/tmp/adm_config.json`: Ryu enters standby during Mininet boot and starts its experiment stopwatch strictly at traffic launch ($t=0$).
- Ground-truth onset reference: latency is calculated against the first 100ms kernel link sampler sample $\ge 80\%$.
- Added socket cleanup inside Mininet host namespaces (`h1`–`h4`) to prevent port 5201/5203 binding collisions.
- Re-executed scenarios with synchronized timebases:
  - `burst_adaptive`: 222 messages, 3.07s detection latency (32.7% message reduction vs Fixed 1.0s).
  - `burst_fixed_1`: 330 messages, 2.36s detection latency.
  - `burst_threshold`: 234 messages, 3.69s detection latency.
  - `stable_adaptive`: 186 messages, 43.6% message reduction vs Fixed 1.0s (186 vs 330).
- Confirmed timeline alignment in Figure 4 (`adaptation_timeline.png`): controller tracks link saturation with zero boot lag, contracting interval to 1.01s during the burst and relaxing to 1.68s post-congestion.
- Updated `results_summary.md`, academic plots, and test suite. All 69 unit tests passing cleanly.

## Stage 5 - extended patterns (`random_mix`), multi-threshold evaluation & interactive dashboard
- Added `random_mix` traffic schedule in `adaptive_monitoring/logic.py` (`ALL_PATTERNS = ("stable", "burst", "ramp", "random_mix")`), interleaving calm fixed segments, moderate/high bursts, and multi-stage ramps with deterministic seeding (`seed=42`).
- Added dual-threshold congestion episode evaluation (`60%` / 6 Mbps and `80%` / 8 Mbps) via `scheduled_episodes()` and `evaluate_threshold_metrics()` in `logic.py` and `threshold_eval` logging in `run_experiment.py`.
- Updated `ryu_app.py` (`RULES` cross-host reachability and dynamic `congestion_threshold`), `run_matrix.py` (`--all-patterns`, `--patterns`, `--strategies`, `--congestion-threshold`, `--seed`, auto Python interpreter discovery), and `plot_results.py` (per-pattern timelines and `--threshold`).
- Verified 60s `random_mix` evaluation at 80% threshold: `adaptive` achieves `100%` episode recall (`4/4` episodes, 0 false alerts, `498` total messages vs. `678` for `fixed_1`), while `fixed_2` misses 2/4 episodes (`50%` recall) and `threshold` misses 1/4 (`75%` recall).
- Implemented the interactive 6-switch IoT web dashboard (`dashboard/server.py`, `dashboard/ryu_demo_app.py`, `dashboard/topology_6sw_iot.py`, `dashboard/static/`) supporting both Simulation mode (`--simulate`) and Live Mininet + Ryu mode (`--live`), plus unit tests in `tests/test_adaptive_patterns_and_thresholds.py` and `tests/test_dashboard.py`.

