# Phase 1.5 Live Validation: Project Guide

This guide explains how the live validation works, which commands are used, and what problems were found and fixed. Phase 1 trained the saved LightGBM detectors. Phase 1.5 checks those already-trained models against fresh traffic generated inside a Mininet network controlled by Ryu. It does not retrain the models or use the collector's label field as ground truth.

## How a live run works

1. The Ryu app at controller/ryu_apps/stats_collector.py connects to Open vSwitch and polls flow statistics every five seconds.
2. The Mininet runner at traffic_gen/run_traffic_matrix.py starts the topology and bounded traffic for one scenario. A run produces a CSV, collector metadata JSON, and a manifest JSON.
3. The collector CSV label column is always zero and is ignored. Ground-truth labels are reconstructed by validation from each run manifest, using the attack time window and attacker/victim IP rules. The manifest is written by the orchestrator.
4. scripts/check_csv.py checks the CSV schema and required data. scripts/check_run.py checks a run against its manifest and expected labels. scripts/validate_live.py compares the live feature distribution and evaluates both models; it writes artifacts/live/live_summary.md when all inputs are ready.

The 18-feature detector is artifacts/kaggle/best_model.joblib with metadata in best_model_meta.json. The 16-feature comparison detector is artifacts/kaggle/lightgbm_robust.pkl with lightgbm_robust_meta.json. Live validation reuses both saved artifacts; it should not retrain them.

## Main commands

Run commands from the repository root on the Ubuntu VM.

### Offline preflight

    bash scripts/preflight.sh

This checks the Ryu virtual environment, system Mininet/Python tools, Open vSwitch, saved model loads, controller port, free memory, and writable live-data directory.

### Start Ryu once

    tmux new-session -d -s ryu_phase15 'cd ~/ddos-attack-detection-mitigation && source ~/venv-ryu/bin/activate && ryu-manager controller/ryu_apps/stats_collector.py > /tmp/ryu_phase15.log 2>&1'
    tmux ls
    tail -30 /tmp/ryu_phase15.log

Ryu uses Python 3.9 from ~/venv-ryu. Mininet scripts use system Python and require root privileges.

### Run the sanity scenario

    sudo mn -c
    printf 'none\n' | sudo tee /tmp/sdn_run_id.txt >/dev/null
    sudo python3 traffic_gen/run_traffic_matrix.py --sanity
    python3 scripts/check_csv.py data/real_mininet/sanity_benign.csv

The sanity CSV must be fresh because the collector appends to an existing file. For a deliberate rerun, remove only that run's CSV, manifest, and collector metadata. Do not relax the checker if Pairflow is zero or the schema is wrong; diagnose the cause.

### Run one scenario or the full matrix

    sudo python3 traffic_gen/run_traffic_matrix.py --list
    sudo python3 traffic_gen/run_traffic_matrix.py --only run_04_syn_flood_high
    sudo python3 traffic_gen/run_all.py --dry-run
    sudo python3 traffic_gen/run_all.py

Start a long matrix in its own tmux session, with Ryu in a separate session. The resume logic skips a scenario only when both its CSV and manifest exist; check both files before counting it done. The fixed matrix has twelve scenarios, from run_01_sanity through run_12_mixed_multi.

### Check runs and make the final summary

    python3 scripts/check_csv.py data/real_mininet/run_01_sanity.csv
    python3 scripts/check_run.py run_01_sanity
    python3 scripts/validate_live.py

Run both checkers for every run ID. Read artifacts/live/live_summary.md only after validate_live.py creates it successfully.

## Problems found and fixes

### Pairflow share was zero

The non-IP learned forwarding flow did not match on EtherType. An ARP rule could therefore match later IPv4 packets in the reverse direction. The switch forwarded those packets without generating the reverse IPv4 PacketIn events used by Pairflow accounting. Ping or HTTP still worked, so connectivity alone did not expose the measurement bug.

The controller now constrains the learned non-IP rule to the observed EtherType. It does not install proactive reverse IP rules. Regression test test_arp_flow_is_limited_to_arp_ethertype checks the ARP rule. After the fix, Pairflow share was above zero in the verified sanity and attack runs; exact shares are in docs/PHASE_1_5_EXECUTION_LOG.md.

### Matrix parent exited with status 143

Status 143 means SIGTERM. Mininet hosts share the VM process namespace. The old cleanup used broad name-based commands including killall with python3; that could match and terminate the matrix parent.

Traffic helpers are now started through each Mininet host's popen method. The scenario records the exact Popen handles and terminates only those, waits up to two seconds, then kills a recorded process if needed. Cleanup writes none to the run ID before terminating helpers, and then calls net.stop(). Matrix children use start_new_session=True. Regression tests reject pkill/killall patterns that target Python and check with fake host processes that cleanup leaves unrecorded processes untouched.

## Safety and data handling

- Attack traffic stays between Mininet hosts in the 10.0.0.x lab network.
- Do not use hping3 --flood. Randomized-source traffic is capped at 200 pps (-i u5000); other traffic is capped at 1000 pps (-i u1000).
- Check available memory with free -h before a run.
- Do not train on the VM while scenarios are running. Do not change the dataset or saved models for live validation.
- Use sudo mn -c and exact file paths for cleanup; avoid broad process or file deletion.
- No commit or push is part of this task.

## Final Phase 1.5 results (2026-10-27)

The full 12-run matrix completed: 7 scenarios ran in the resumed matrix, 5 valid runs were skipped, and the runner reported `DONE=7 SKIPPED=5 FAILED=0`. Every run had its CSV and manifest and passed both `check_csv.py` and `check_run.py`. The sanity run passed with 2,364 rows and Pairflow share 0.9949. The matrix Pairflow shares ranged from 0.1478 (high UDP) to 0.9956 (slowloris); see the execution log for every run.

B7 wrote `artifacts/live/live_summary.md` after scoring both saved models over 124,283 rows from 13 CSVs. The 18-feature model had overall F1 0.0665 raw and 0.0664 with two-poll smoothing. The 16-feature fallback had F1 0.0001 raw and 0 with smoothing. These are poor live results; neither model is ready to deploy. Smoothing cut false positives for the 18-feature model but did not improve recall.

There is no Kaggle held-out test split in `data/raw`, so a distribution comparison and feature skew result cannot be computed. The summary labels this unavailable instead of claiming no skew. The two Phase 1 detector tests still fail because the model expects 18 features while the inference code supplies 5; the artifact exists, and tests were left unchanged.

For detailed commands, per-run checks, Pairflow fix, SIGTERM cleanup change, model metrics, and exact failure details, read `docs/PHASE_1_5_EXECUTION_LOG.md`. No training or GitHub operation was performed.
