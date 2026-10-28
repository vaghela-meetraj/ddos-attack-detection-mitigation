# Phase 1.5 Execution Log

**Status:** Step 0 read-only audit complete; waiting for the user’s explicit `go` before implementation or live runs.
**Audit date:** 2026-10-26
**Repository:** `/home/meetraj/ddos-attack-detection-mitigation` on the existing Ubuntu SSH session.
**Starting revision:** `16c48c0` (`main`, matching the displayed `origin/main` ref).

## Project summary

This is an SDN/IoT DDoS detection project. Phase 1 trained and exported a Kaggle LightGBM model using an 18-column runtime schema and a threshold of 0.861, with a 16-feature fallback that excludes `Protocol` and `port_no`. The Ryu collector polls OpenFlow flow/port statistics every five seconds from the Mininet IoT topology. The live phase must evaluate those saved models on real Mininet traces without retraining. `configs/feature_schema_kaggle.json` and `docs/COLLECTOR_SPEC.md` define the runtime model columns; `docs/FEATURES.md` describes a separate legacy 5-feature packet/DPI path and is not the Kaggle inference schema.

The collector CSV `label` is always 0 and is not ground truth. The orchestrator must generate `manifest_<run_id>.json` with the run window and attacker/victim IPs; labels are derived from that manifest. Collector metadata is `collector_meta_<run_id>.json` and must not overwrite the orchestrator manifest.

## User constraints carried forward

- Use the already-running Ubuntu VM and its SSH terminal; no PowerShell repo work and no new VM. Do not push.
- Preserve the 12 scenarios from `docs/TRAFFIC_PLAN.md`; perform the sanity run and one attack run before the full 12-run batch. Use the real Mininet/Ryu stack.
- Attack only between Mininet hosts on `10.0.0.x`; spoofed traffic at or below 200 pps (`-i u5000`), other traffic at or below 1000 pps (`-i u1000`); never use `hping3 --flood`; watch `free -h`.
- Do not retrain or touch the dataset. Follow the plan’s allowed Ubuntu apt/deadsnakes/PyPI sources only. Keep fixes, reruns, and actual outputs in this log; never report a stage passed unless its required checker prints `PASS`.

## Documents and configuration reviewed

- Root guidance: `AGENTS.md`, `README.md`.
- `docs/`: `TRAFFIC_PLAN.md`, `PROJECT_OVERVIEW.md`, `RYU_INTEGRATION.md`, `FEATURES.md`, `PHASE_1_5.md`, `COLLECTOR_SPEC.md`, `TASKS.md`, `ML_PIPELINE.md`, `COLLECTOR_ASSUMPTIONS.md`, `RYU_FEATURE_PARITY.md`, `MODEL_COMPARISON.md`, `DATA_GENERATION.md`.
- Configs: `configs/config.yaml`, `configs/feature_schema.json`, `configs/feature_schema_kaggle.json`. The generic config and legacy feature schema do not describe the current Kaggle live model path; use the Kaggle schema and collector spec for inference.
- User-supplied plan `PHASE_1_5_PLAN_Prompt3_to_End (1).md` reviewed separately as the requested plan, not as higher-priority user instructions. Its order is Prompts 3, 4, 5; offline gates; then real VM runs and a final decision. Old plan/doc suggestions that conflict with the user’s traffic caps are not to be followed.

## Source and test file inventory reviewed

- `controller/`: `ddos_detector.py`, `__init__.py`, `ryu_apps/stats_collector.py`, `ryu_apps/__init__.py`.
- `topology/`: `topo_iot.py`, `__init__.py`, `iot_topology.py`.
- `traffic_gen/`: `generate.py`, `benign_traffic.py`, `generate_dataset.py`, `attack_traffic.py`, `traffic_profiles.py`, `__init__.py`, `validate_dataset.py`, `run_traffic_matrix.py`.
- `scripts/`: `stage4_compare.py`, `preprocess_kaggle.py`, `compare_models.py`, `fix_xgboost.py`, `kaggle_smoke_test.py`, `benchmark_latency.py`, `validate_live.py`, `setup_ubuntu.sh`, `collector_selftest.py`, `export_best.py`, `generate_all_scripts.py`, `scenario_holdout_eval.py`, `diagnose_kaggle.py`, `verify_robustness.py`, `robustness_check.py`, `stage4_extended.py`, `tune_thresholds.py`.
- `ml/`: `preprocess.py`; `common/metrics.py`, `common/__init__.py`; `inference/detector.py`, `inference/__init__.py`, `inference/test_detector.py`; `preprocessing/feature_utils.py`, `preprocessing/preprocess.py`, `preprocessing/__init__.py`; `models/__init__.py`; training files `train_lightgbm.py`, `train_xgboost.py`, `train_random_forest.py`, `train_mlp.py`, `train_logreg.py`, `train_gradient_boosting.py`, `train_extra_trees.py`, `train_svm.py`, `train_knn.py`, `train_isolation_forest.py`, `train_decision_tree.py`, `train_naive_bayes.py`; and all 12 `ml/models/results/*_metrics.csv` files.
- `tests/`: `test_stats_collector.py`, `test_topo_iot.py`, `test_features.py`, `__init__.py`, `test_detector.py`, `test_inference.py`. Tests were read but not run during this read-only step.

The model training scripts are training/evaluation entry points and can write artifacts; none were executed. The legacy detector/inference code uses the old 5-feature path and cannot stand in for the Kaggle 18/16-feature runtime evaluation.

## Plan checkpoints and current findings

The 12-run matrix in `docs/TRAFFIC_PLAN.md` is: `run_01_sanity` (60 s), `run_02_benign_steady` (120 s), `run_03_benign_bursty` (120 s), `run_04_syn_flood_high` (120 s), `run_05_syn_flood_mod` (120 s), `run_06_udp_flood_high` (120 s), `run_07_udp_flood_mod` (120 s), `run_08_icmp_flood` (120 s), `run_09_icmp_smurf` (120 s), `run_10_lowrate_pulsing` (180 s), `run_11_lowrate_slowloris` (180 s), and `run_12_mixed_multi` (180 s). Topology IPs are sensors `10.0.0.1`–`.4`, camera `.5`, user `.6`, attackers `.11`–`.13`, and victim `.100`.

- **Prompt 3 remaining:** repair `traffic_gen/run_traffic_matrix.py`; add `traffic_gen/run_all.py`; keep the matrix; implement live Ryu connection readiness, safe capped in-network traffic, run IDs, cooldown, orchestrator ground-truth manifests, and reliable cleanup. Add the planned list/only/sanity/dry-run interfaces and README commands. Import failure in live mode must fail clearly, not masquerade as a successful dry-run.
- **Prompt 4 remaining:** add `scripts/check_csv.py`, `scripts/check_run.py`, and `scripts/preflight.sh`; repair `scripts/validate_live.py` for manifest-derived labels, saved 18/16 models and threshold metadata, ordered timestamps, raw and consecutive-poll-smoothed metrics, per-attack and per-run reporting, comparison with the Kaggle test split, and distribution statistics.
- **Prompt 5 remaining:** implement and run the offline gate and selftests, plus plan-required dry-run/fake-runner checks, and write `docs/VM_RUNBOOK.md`.
- **Part B/C remaining:** real VM preflight; start Ryu once from repo root using `~/venv-ryu` (Python 3.9); run sanity and require `check_csv.py` to print `PASS`; run one bounded attack and require `check_run.py` to print `PASS`; then run all 12 and require every `check_run.py` to print `PASS`; run `validate_live.py` and use its actual metrics and skew analysis for the decision. No live stage has been attempted.

Findings to address after `go`: the current matrix runner starts a network without a configured/waited-for RemoteController, does not create the orchestrator manifest, has incomplete daemon/network cleanup and falls back to dry-run on `ImportError`; the existing scenario definitions contain rates above the user's caps. The attack generator has unsafe defaults and lacks the plan's mixed/Slowloris behaviors; preserve the file as the plan directs where possible and implement only bounded traffic. The existing `validate_live.py` can use synthetic fallback data, consumes the collector CSV label, does not load a distinct 16-feature artifact correctly, lacks reliable timestamp ordering for smoothing, and writes fixed conclusions. Generic training scripts have retraining paths and must not be invoked. The root README and some historical docs/configs are stale or conflict with the current Kaggle collector schema.

A pre-existing `artifacts/live/live_summary.md` reports 600 evaluated rows and identical model results: raw Precision 1.000 / Recall 0.788 / F1 0.882 / FPR 0%; two-poll smoothing Precision 1.000 / Recall 0.092 / F1 0.169 / FPR 0%. It also claims smoothing preserved high recall and the 16-feature model is superior, which its own table does not support. The report lists large shifts for `dur`, `tot_dur`, `packetins`, `byteperflow`, `pktrate`, `tx_bytes`, `rx_bytes`, `tx_kbps`, `rx_kbps`, and `tot_kbps`. Treat every figure as **unverified prior output**: the live-data directory contains only `.gitkeep`, and the inspected validator has a synthetic-data path. Existing files are `artifacts/live/live_summary.md`, `confusion_matrix_16feat.png`, and `confusion_matrix_18feat.png`; none were regenerated or accepted as Phase 1.5 results.

## Step 0 command and observation log

Read-only audit commands and observations (executed in the Ubuntu SSH terminal unless noted):

| Command / action | Actual observation |
|---|---|
| `ls -la` | Repository root contains `AGENTS.md`, `README.md`, `configs/`, `controller/`, `docs/`, `ml/`, `scripts/`, `tests/`, `topology/`, `traffic_gen/`, `artifacts/`, and `data/` among other entries. |
| `git log -8 --oneline --decorate` | `16c48c0 (HEAD -> main, origin/main, origin/HEAD) Phase 1.5: collector patch (src_ip/dst_ip, collector_meta naming)`; `bf04da2 chore: add ubuntu environment setup script`; `0be0627 feat(phase-1.5): add Mininet traffic generation suite, live validation engine, and summary artifacts`; `4692ac2 feat(phase-1.5): implement OpenFlow stats collector, IoT topology, and unit tests`; `d065dd7 chore: ensure mid_sem directory and state files are ignored`; `ca7bd5d Add Phase 1.5 docs`; `5704f17 docs: formalize ML pipeline specifications, agent constraints, and evaluation reports`; `d9219f0 Complete ML Pipeline and Final Model Selection for DDOS Detection`. |
| `git status --short --branch` (before this log) and `git diff --stat` | Output: `## main...origin/main`; no diff output. The tree was clean before creating this requested log. |
| `git pull` | Authentication prompt appeared. Per user direction, the operation was canceled; no pull completed, no credentials were entered, and no push was attempted. The local clone at `16c48c0` is used. |
| `find`/`cat` source inventory and reads listed above | Source and documentation read; no tests, training, Mininet, Ryu, or attack traffic run in Step 0. |
| `sed -n '1,270p' scripts/validate_live.py` | First UI entry was malformed and emitted `sed: can't read scripts/validate_live.pysed: No such file or directory` and `sed: can't read 1,270p: No such file or directory`. Re-entered the correct command and reviewed the file. This was a terminal-input issue only; no repository file changed. |
| `git status --short --branch; git diff --stat; if test -e docs/PHASE_1_5_EXECUTION_LOG.md; ...; find artifacts/live data/real_mininet ...` | Output: `## main...origin/main`, no diff, `EXECUTION_LOG_ABSENT`; then the two existing confusion-matrix PNGs and `live_summary.md`; `data/real_mininet/.gitkeep`. |
| `cat artifacts/live/live_summary.md` | Read the pre-existing report summarized above; it is not accepted as verified live evidence. |

## Done vs. remaining

**Done in this Step 0:** read the requested project guidance, docs, configs, git history, all listed files in the specified source/test trees, and the supplied plan; recorded the baseline, scenario matrix, findings, and next-stage order. No code, model, dataset, or runtime changes; no tests or traffic executed.

**Remaining after user `go`:** implement Prompts 3/4/5 in order; run all required offline gates and fix any failures; do a VM preflight; perform real Mininet/Ryu sanity, one-attack, then 12-matrix runs within caps; validate only from manifests and saved models; append every command/output/problem/fix; produce actual `artifacts/live/live_summary.md` and the final decision/report. Keep changes in small local commits; never push.

**Current stop point:** this log is the requested Step 0 documentation change. No implementation will begin until the user says `go`.

## Log bootstrap and verification

| Command / action | Actual observation |
|---|---|
| `cat > docs/PHASE_1_5_EXECUTION_LOG.md` followed by `Ctrl+D` | The Step 0 log was written in this documentation-only change; shell prompt returned. |
| `wc -l docs/PHASE_1_5_EXECUTION_LOG.md; sed -n '1,28p' docs/PHASE_1_5_EXECUTION_LOG.md | fold -w 110; git status --short; git diff --check` | `73 docs/PHASE_1_5_EXECUTION_LOG.md`; preview showed the expected opening and sections; `?? docs/PHASE_1_5_EXECUTION_LOG.md`; `git diff --check` emitted no diagnostics. |
| `grep -n '^#' docs/PHASE_1_5_EXECUTION_LOG.md; tail -n 18 docs/PHASE_1_5_EXECUTION_LOG.md; git diff --check` | Section headings present through `## Done vs. remaining`; tail contains final stop point; `git diff --check` emitted no diagnostics. |

## 2026-10-26 live sanity diagnostic update
- `python3 scripts/check_csv.py data/real_mininet/sanity_benign.csv` reported 902 rows, all required columns present, Pairflow constant at 0, and `FAIL - Pairflow has no 1 values`. CSV label is ignored.
- The sanity runner's reverse ping from 10.0.0.100 to 10.0.0.1 received 3/3 replies (0% loss); Pairflow still failed.
- During a diagnostic sanity run, `sudo ovs-ofctl -O OpenFlow13 dump-flows s1` showed client-to-victim IP flows; no reverse IP flow was visible in the captured table output. Mininet emitted HTB quantum and qdisc warnings during setup.
- No attack-only run or 12-scenario run has started. Next: inspect the controller's installed-flow behavior and plan requirements, then rerun the unchanged gate only after a specific fix.

## 2026-10-26 Phase 1.5 verification update

The user authorized completing the work in the already running Ubuntu VM. GitHub operations, commits, and pushes remain prohibited by the user's direct instruction; no pull, push, or commit was performed.

### Commands and observed results

- python3 traffic_gen/run_traffic_matrix.py --list, --dry-run, and python3 traffic_gen/run_all.py --dry-run: all 12 existing run IDs were listed; dry-run reported DONE=12 SKIPPED=0 FAILED=0. These are planning checks only, not live validation.
- ~/venv-ryu/bin/python controller/ryu_apps/stats_collector.py --selftest: self-tests passed.
- python3 -m py_compile traffic_gen/run_traffic_matrix.py: passed after adding bounded reverse HTTP and ping probes to the benign sanity traffic.
- Live sanity via sudo python3 traffic_gen/run_traffic_matrix.py --sanity: the reverse ping reported 3/3 replies and reverse HTTP returned 200. The latest CSV had 3,085 rows and varied flows, but all Pairflow values were 0. python3 scripts/check_csv.py data/real_mininet/sanity_benign.csv printed FAIL - Pairflow has no 1 values; the sanity gate did not pass.
- During the live sanity run, a full sudo ovs-ofctl -O OpenFlow13 dump-flows s1 snapshot showed client-to-victim IP flows and a priority=0 actions=CONTROLLER table-miss entry, but no victim-to-client IP flow entries. Reverse application traffic succeeded, yet the controller did not install reverse IP rules. This remains unresolved; no attack run was started because the plan requires a passing sanity gate first.
- Fake-run chain: python3 scripts/make_fake_runs.py --output-dir data/phase15_fake_20261026, then check_csv.py and check_run.py for every generated CSV. Observed FAKE_CSV_COUNT=12 CHECK_PASS_LINES=24; the last run (run_12_mixed_multi) printed PASS. Fake results are not live evidence.
- Fake validator: ~/venv-ryu/bin/python scripts/validate_live.py --data-dir data/phase15_fake_20261026 --output-dir data/phase15_fake_validation_20261026 wrote a summary with 12 runs, 240 rows, and models_scored=1. It warned the 16-feature model artifact was missing. This summary is synthetic and is not the required final live summary.
- ~/venv-ryu/bin/python -m pytest -q tests: 2 failed, 50 passed, 3 warnings. Both failures are tests/test_detector.py::test_detector_benign and tests/test_detector.py::test_detector_attack because the detector model or metadata file is not found at the test default best_model path.
- bash scripts/preflight.sh: PREFLIGHT_EXIT=1. It passed the Ryu venv, Ryu manager, Mininet import, hping3, iperf3, OVS, active Open vSwitch, 18-feature model load, Ryu port 6653 listener, and live data directory checks. It failed the 16-feature model load because the artifact is absent. Memory was approximately 5.8 GiB total with over 4 GiB available.
- The system Python lacks scikit-learn; validator and pytest commands therefore use ~/venv-ryu (Python 3.9).

### Current status

- Done: Phase 1.5 scripts exist; the fake-run generator created 12 temporary fixtures and all checker runs passed before those fixtures were cleaned up; collector self-test passes; Ryu and Mininet prerequisites are present; execution evidence is recorded here.
- Remaining/blocking: sanity check_csv.py still fails on Pairflow, so the single attack run and 12 live scenarios were not started. The 16-feature model artifact is missing, preventing two-model live validation. The existing detector tests also fail due their default artifact path. No live metrics or final artifacts/live/live_summary.md have been produced.
- No model was retrained, no dataset was touched, no check was weakened, no secrets were printed, and no GitHub operation, commit, or push was performed.
- Added docs/VM_RUNBOOK.md with the live sequence and stop conditions. The synthetic fake-run directories were removed after checks; PASS counts and validator output remain recorded above.

## 2026-10-27 — Pairflow diagnosis and fix

- Read `docs/VM_RUNBOOK.md`, `scripts/preflight.sh`, and the scenario runner. Confirmed the planned order: offline preflight, benign sanity, B4, B5, validation. The sanity runner is 60 seconds; full matrix durations and bounded pps are unchanged.
- Live evidence from the prior instrumented run: Ryu logged only one IPv4 PacketIn (`10.0.0.1 -> 10.0.0.2`, `in_port=1`, `out_port=2`, flow installed). No reverse IPv4 PacketIn or handler exception. OVS dumps had forward ICMP and both MAC directions but no reverse IP entry. `ovs-vsctl get-fail-mode s1` returned `secure`. Flow match repr samples contained only L2 fields for both directions.
- Root cause: non-IP (ARP) forwarding entries matched only ingress port and MAC pair, so the learned ARP L2 flow could also match IPv4 and suppress subsequent reverse IPv4 PacketIns.
- Fix in `controller/ryu_apps/stats_collector.py`: constrain non-IP flows by observed `eth_type`; no reverse-direction flows were added. Added `test_arp_flow_is_limited_to_arp_ethertype` in `tests/test_stats_collector.py`. Regression test failed before fix (`KeyError: eth_type`) and passed after fix (`1 passed`).
- Full pytest after fix: `2 failed, 51 passed`; both failures are detector tests using root-relative model paths (`best_model.joblib`, `best_model_meta.json`) while the VM artifacts are in `artifacts/kaggle/`.
- `ls artifacts/kaggle`: found `best_model.joblib` and `best_model_meta.json`; no 16-feature model artifact is present. `.gitignore` ignores root `*.joblib` and `artifacts/kaggle/*.pkl`; it does not ignore artifact `.joblib` models. No retraining or model changes made.
- `bash scripts/preflight.sh`: all environment and 18-feature model checks PASS; 16-feature model check FAILS (missing/incompatible artifact); memory 5.8 GiB total, 575 MiB free, 4.2 GiB available; Mininet data directory writable. This blocks the offline gate until the 16-feature model is located or addressed.

## Resume checkpoint (2026-10-27)

### Pairflow diagnosis and fix

- Root cause: the learned non-IP L2 flow matched ingress port and MAC addresses but omitted EtherType. That broad match could also catch reverse-direction IPv4 packets, so OVS handled them without sending a PacketIn; the logs showed no reverse PacketIn, rather than an exception or incorrect output port.
- Change: constrain the non-IP learned flow with the observed packet EtherType. No reverse-direction flows were installed proactively.
- Regression test: `tests/test_stats_collector.py::test_arp_flow_is_limited_to_arp_ethertype` reproduced the issue and passed after the change.
- Sanity output: `scripts/check_csv.py data/real_mininet/sanity_benign.csv` printed PASS; Pairflow share of `1` was 0.1403 (14.03%).
- Preliminary B4 attack output: `scripts/check_csv.py data/real_mininet/run_04_syn_flood_high.csv` printed PASS; Pairflow share of `1` was 0.7381 (73.81%). `scripts/check_run.py run_04_syn_flood_high` printed PASS. That B4 output was later removed during cleanup because an interrupted rerun had appended partial data; the value above is the verified earlier output and will be superseded by the fresh matrix run.

### Cleanup before matrix rerun

- Terminated the stopped shell job for the interrupted matrix run. There was no separate hung run tmux session; `ryu_phase15` was retained/restarted as needed.
- Ran `sudo mn -c`; this also terminated the Ryu process on this VM. Restarted Ryu in tmux from the repository root.
- Wrote `none` to `/tmp/sdn_run_id.txt`.
- Deleted partial CSV, collector metadata, and manifests for runs 02–05 so the append-only collector cannot mix partial and fresh data.
- Verified `run_01_sanity` has a CSV and manifest; `python3 scripts/check_run.py run_01_sanity` printed PASS.
- `free -h`: 5.8 GiB total, 1.2 GiB used, 654 MiB free, 4.2 GiB available, 2.0 GiB swap free.

### Resume cleanup regression fix (2026-10-27)

- Root cause already confirmed by the audit log: the per-host cleanup invoked `killall -q hping3 iperf3 python3`, which also matched the run orchestrator in Mininet's shared PID namespace and sent SIGTERM at scenario boundaries.
- Reworked `traffic_gen/run_traffic_matrix.py`: iperf3 server/client, ping, HTTP server/client-loop, and hping3 helpers now start through `host.popen(...)`; their Popen handles are recorded for the scenario. Mixed-vector attacks use three tracked hping3 handles. Removed the global/name-based cleanup and all `host.cmd(... &)` shell-background helpers. Finalization attempts `/tmp/sdn_run_id.txt = none` first, terminates only recorded handles, waits 2 seconds before kill escalation, then attempts `net.stop()`. Each cleanup stage logs exceptions independently.
- `traffic_gen/run_all.py` launches each scenario child with `start_new_session=True`.
- Added `tests/test_traffic_cleanup.py`: static scan for Python name-kills in `traffic_gen/*.py`, and fake-host/fake-Popen test that verifies only recorded handles are terminated and timeout escalation calls `kill()`.
- Verification: `python3 -m py_compile traffic_gen/run_traffic_matrix.py traffic_gen/run_all.py tests/test_traffic_cleanup.py` completed with no error; `python3 -m unittest discover -s tests -p test_traffic_cleanup.py -v` reported 2 tests, `OK`. The VM lacks pytest (`No module named pytest`), so no package was installed; the standard-library test runner was used. An initial generated HTTP probe string failed syntax compilation because `while` was placed in a semicolon-separated one-liner; replaced it with a newline-joined multiline program. Recheck printed `HTTP probe code compiles`. Static scan reported no unsafe name kills and no shell-background markers in the runner.
- Timestamp freshness check (no files deleted): `run_02_benign_steady.csv` has 1,372 rows, max timestamp 1793094056.255880; manifest `attack_stop_ts` is null, `run_stop_ts` 1793094070.720368, comparison cutoff `run_stop_ts + 2*poll_sec` = 1793094080.720368; max is 24.464489 seconds before cutoff. `run_05_syn_flood_mod.csv` has 12,067 rows, max timestamp 1793094506.847780; `attack_stop_ts` 1793094481.633274, `run_stop_ts` 1793094511.656343, cutoff `attack_stop_ts + 2*poll_sec` = 1793094491.633274; max is 15.214506 seconds after that cutoff but 4.808563 seconds before `run_stop_ts`. Since run 05's last row is within the recorded scenario window, it is retained as post-attack observation data, not stale rows after parent death.
- `free -h` before resuming: 5.8 GiB total, 1.3 GiB used, 560 MiB free, 4.2 GiB available, 2.0 GiB swap free. One `ryu_phase15` tmux session and one Ryu manager were present; no matrix process was listed. `sudo auditctl -l` displayed the active SIGTERM audit rule (`-a always,exit -F arch=b64 -S kill,tkill,tgkill -F a1=0xF -F key=sigterm`).
- Remaining at this checkpoint: privileged `sudo mn -c` cleanup and `/tmp/sdn_run_id.txt` reset, then live matrix rerun and per-run checks, B6/B7, Part C, Windows results copy. No model training or GitHub actions performed.

## Resume checkpoint — 2026-10-27 (VM)

- Offline gate: bash scripts/preflight.sh printed PASS for the Ryu venv, system Mininet/Python tools, hping3, iperf3, OVS, both 18- and 16-feature model loads, controller port, memory, and writable live-data directory.
- Fresh sanity: removed only the stale sanity_benign CSV, manifest, and collector metadata; ran sudo mn -c, reset /tmp/sdn_run_id.txt to none, then ran sudo python3 traffic_gen/run_traffic_matrix.py --sanity with Ryu in tmux. The scenario log reported 3/3 reverse pings and HTTP 200.
- Check: python3 scripts/check_csv.py data/real_mininet/sanity_benign.csv printed PASS. Pairflow: 2,364 rows, 2,352 ones, share 0.9949.
- Detached sudo -n python3 could not run because sudo requires an interactive tty after its ticket expired. Refreshed sudo from the SSH shell; Ryu was restarted after mn -c removed the earlier tmux server. The sanity run itself completed in the interactive SSH shell.
- Project guide added: docs/PHASE_1_5_GUIDE.md (83 lines; includes workflow, commands, ground-truth labeling, safety limits, and Pairflow/SIGTERM fixes).
- Earlier checks still stand: runs 01–05 have CSV and manifest and both per-run checkers printed PASS. Existing run_02/run_05 timestamp comparison is recorded above in this log; neither required deletion.

### Matrix checkpoint: run 06
- Observed run 06 finish at 2026-10-27 18:00:05.948; `run_all.py` parent PID 4790 remained alive at the scenario boundary.
- Progress then showed run 07 (`run_07_udp_flood_mod`) RUNNING.
- `python3 scripts/check_csv.py data/real_mininet/run_06_udp_flood_high.csv`: PASS; 17,583 CSV rows; Pairflow=1 share 0.1478.
- `python3 scripts/check_run.py run_06_udp_flood_high`: PASS; 14,933 manifest-labeled attack rows.

### Matrix checkpoint: run 07
- Observed run 07 finish at 2026-10-27 18:03:17.057; parent PID 4790 remained alive after completion.
- Reverse ping received 3/3 replies; reverse HTTP returned 200.
- `python3 scripts/check_csv.py data/real_mininet/run_07_udp_flood_mod.csv`: PASS; 11,532 rows; Pairflow=1 share 0.2216.
- `python3 scripts/check_run.py run_07_udp_flood_mod`: PASS; 8,922 manifest-labeled attack rows.

### Matrix checkpoint: run 08
- Observed run 08 finish at 2026-10-27 18:05:58.368; parent PID 4790 remained alive.
- `python3 scripts/check_csv.py data/real_mininet/run_08_icmp_flood.csv`: PASS; 5,572 rows; Pairflow=1 share 0.9885.
- `python3 scripts/check_run.py run_08_icmp_flood`: PASS; 24 manifest-labeled attack rows.

### Matrix checkpoint: run 09
- Observed run 09 (`run_09_icmp_smurf`) finish at 2026-10-27 18:08:49.512; parent PID 4790 remained alive.
- `python3 scripts/check_csv.py data/real_mininet/run_09_icmp_smurf.csv`: PASS; 2,593 rows; Pairflow=1 share 0.9865.
- `python3 scripts/check_run.py run_09_icmp_smurf`: PASS; 6 manifest-labeled attack rows.

### Matrix checkpoint: run 10
- Observed run 10 (`run_10_lowrate_pulsing`) finish at 2026-10-27 18:12:31.050; parent PID 4790 remained alive.
- `python3 scripts/check_csv.py data/real_mininet/run_10_lowrate_pulsing.csv`: PASS; 12,441 rows; Pairflow=1 share 0.9911.
- `python3 scripts/check_run.py run_10_lowrate_pulsing`: PASS; 9,224 manifest-labeled attack rows.

#### Checkpoint — run 11 (`run_11_lowrate_slowloris`)

- CSV and manifest and collector metadata exist.
- `python3 scripts/check_csv.py data/real_mininet/run_11_lowrate_slowloris.csv` printed `PASS` (27,622 rows; Pairflow=1 share 0.9956).
- `python3 scripts/check_run.py run_11_lowrate_slowloris` printed `PASS` (16,807 manifest-labeled attack rows).
- Matrix parent PID 4790 remained alive after run 11; run 12 started.

## Final Phase 1.5 checkpoint — 2026-10-27 (VM)

- Matrix command completed in tmux: `/tmp/phase15_runs.log` ends `DONE=7 SKIPPED=5 FAILED=0`; the parent survived scenario boundaries and exited normally after run 12. The earlier five valid existing runs were skipped. All 12 matrix runs have a CSV and manifest, and every run printed `PASS` from both `scripts/check_csv.py` and `scripts/check_run.py`.
- Sanity gate: `check_csv.py` printed `PASS`; 2,364 rows, Pairflow 1 share 0.9949 (2,352 ones). The separate sanity run also completed with HTTP 200 and 3/3 reverse ping replies.
- Pairflow fix: the learned ARP/non-IP forwarding rule lacked an EtherType constraint and could capture reverse IPv4 traffic, suppressing reverse IPv4 PacketIns used by Pairflow. The rule now matches the observed EtherType; no proactive reverse IP flows were installed. Regression test `test_arp_flow_is_limited_to_arp_ethertype` covers the rule. Pairflow shares by matrix run: run01 .8129, run02 .8542, run03 .8544, run04 .8406, run05 .9116, run06 .1478, run07 .2216, run08 .9885, run09 .9865, run10 .9911, run11 .9956, run12 .6906.
- SIGTERM fix: scenario helpers are started with `host.popen`, tracked as exact Popen handles, and terminated/waited/killed individually; run ID resets to `none` before helper cleanup, then `net.stop()` runs. Matrix scenario subprocesses use `start_new_session=True`. Regression tests cover unsafe broad kill commands and exact-handle cleanup. The matrix parent survived all scenario boundaries. End state: `/tmp/sdn_run_id.txt` contains `none`; Ryu remains available in tmux session `ryu_phase15`; matrix process is finished.
- Run freshness: run02 max timestamp was 24.464489 seconds before run-stop plus two poll intervals. Run05 max was 15.214506 seconds after attack-stop plus two polls, but 4.808563 seconds before run-stop; retained as within-run post-attack observation data.
- Model artifacts: both models loaded without retraining. `artifacts/kaggle/best_model.joblib` (18 features, threshold .861) and `artifacts/kaggle/lightgbm_robust.pkl` (16 features, threshold .996334) were scored. B7: `~/venv-ryu/bin/python scripts/validate_live.py` wrote `artifacts/live/live_summary.md`, scored 13 CSVs (12 runs plus separate sanity), 124,283 rows; missing `tx_kbps`, `rx_kbps`, `tot_kbps` counts all zero.
- 18-feature model overall: raw precision .9832, recall .0344, F1 .0665, FPR .0014; 2-poll precision .9980, recall .0343, F1 .0664, FPR .0002. It detects some SYN/UDP/mixed traffic but has zero F1 for ICMP, ICMP spoof, low-rate pulse, and slowloris runs.
- 16-feature model overall: raw precision 1.0000, recall 0.0000, F1 .0001, FPR .0000; 2-poll precision/recall/F1/FPR all 0.0000. Only isolated near-zero recall in run05 SYN and run12 mixed; smoothing removes those hits. Overall results are poor; smoothing reduces false positives but does not improve useful recall. Do not deploy either model based on these results.
- Distribution comparison/skew: `data/raw` contains no Kaggle held-out test split. The summary now explicitly says feature-distribution comparison and skew analysis are unavailable; no claim of “no skew” is made. The Kaggle comparison was not fabricated.
- Detector tests: `~/venv-ryu/bin/pytest -q tests/test_detector.py` printed 2 failures. Both instantiate the detector with `best_model.joblib`; the detector resolves the model under `artifacts/kaggle/`, so this is not a missing VM artifact. Failure is an interface mismatch: the model expects 18 inputs, while `ml/inference/detector.py` builds a 5-feature frame. Tests were not edited because these are outside live validation.
- No training, Git commit, GitHub access, or push was performed. Windows copy-back was not performed; the live results remain in the VM repository.
- Recommended next step: restore/provide the correct Kaggle held-out split for a real distribution comparison, then investigate the 18-vs-5 detector feature contract and live/offline preprocessing/threshold calibration using scenario/run-separated validation before considering retraining.

## 2026-10-27 — Model-transfer diagnosis and decision

- User directed a read-only diagnosis phase: no traffic reruns, collector edits, retraining, or detector-test edits. Copied only data/raw/kaggle_ddos.csv from the user's Windows repo to the VM after the user ran the interactive SCP command; VM SHA256: e0d9fa511e57b849bf15fbd1d0ac91a83bbd4ad55706eadffe077de6246e4dd3 (12,564,655 bytes).
- Commands: ~/venv-ryu/bin/python scripts/preprocess_kaggle.py; ~/venv-ryu/bin/python -m py_compile scripts/validate_live.py; ~/venv-ryu/bin/python scripts/validate_live.py.
- Preprocessing command output: Dropped 5091 duplicate rows; ordered dt split produced 515 train, 172 validation, 172 test groups. The Kaggle score reproduction ran through the same live validator predict() code, metadata column order, thresholds, and saved artifacts: 18-feature F1 0.893895 / P 0.969825 / R 0.828991 / FPR 0.008267; 16-feature F1 0.830285 / P 0.991407 / R 0.714212 / FPR 0.001998. Both reproduce their saved Phase 1 reference metrics within rounding. No pipeline correction or rescore of live predictions was needed.
- validate_live.py now compares live rows with the full deduplicated raw Kaggle data, records exact Protocol mapping, metadata feature-order contract, tot_dur passthrough, NaN fill behavior and NaN shares, and labels live data from manifests only. Fixed the median ratio display so zero medians are called undefined rather than rendered as misleading huge finite ratios. Reran validation successfully: Runs=13 rows=124283 models_scored=2; live kbps NaN counts all zero.
- Distribution evidence and per-run attack recall are in artifacts/live/live_summary.md; decision and caveats are in docs/PHASE_1_5_DECISION.md. In brief, 18-feature F1 is 0.0665 raw / 0.0664 smoothed; 16-feature F1 is 0.0001 / 0.0000; benign FPR is 0 for both. Main shifts include pktcount median 1 vs 40,374, bytecount 54 vs 5,797,500, dur 10 vs 257, tot_dur 10.688e9 vs 257e9 ns, flows 1,914 vs 5, packetins 238 vs 3,028, and zero live medians for pktperflow, byteperflow, and pktrate. Pairflow share=1 is 0.735 live vs 0.632 Kaggle. Protocol mix also differs substantially.
- This supersedes the earlier execution-log note that the Kaggle distribution comparison was unavailable. This step did not retrain models, touch the collector, rerun traffic, or edit/run the detector tests. Windows results copy-back and local commit are recorded separately when completed.
