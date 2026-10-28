# Phase 1.5 VM Runbook

Run this only inside the Ubuntu VM from the repository root. Use system Python for Mininet and the Python 3.9 Ryu environment for model validation.

## Preconditions

1. Open an Ubuntu shell in the repository root.
2. Verify sudo access with sudo -v, then run bash scripts/preflight.sh. Stop if preflight reports a missing model artifact; do not retrain or substitute another model as part of Phase 1.5.
3. After preflight passes, start one Ryu manager process from the repository root and keep it running:
   - source ~/venv-ryu/bin/activate
   - ryu-manager controller/ryu_apps/stats_collector.py

## Live sequence

1. Confirm the scenario matrix with python3 traffic_gen/run_traffic_matrix.py --list and inspect rates against the project plan.
2. Run the benign sanity scenario: sudo python3 traffic_gen/run_traffic_matrix.py --sanity.
3. Gate the sanity CSV: python3 scripts/check_csv.py data/real_mininet/sanity_benign.csv. Continue only if the script prints PASS. Pairflow must include at least one 1 and flows must vary. Ignore the CSV label column; labels are derived from manifest time windows and attacker/victim IPs.
4. Run the required single attack scenario: sudo python3 traffic_gen/run_traffic_matrix.py --only run_04_syn_flood_high.
5. Check that run: python3 scripts/check_csv.py data/real_mininet/run_04_syn_flood_high.csv, then python3 scripts/check_run.py run_04_syn_flood_high --data-dir data/real_mininet. Continue only when both scripts print PASS.
6. Run the full matrix: sudo python3 traffic_gen/run_traffic_matrix.py.
7. Check every run. For each CSV in data/real_mininet, run python3 scripts/check_csv.py PATH and python3 scripts/check_run.py RUN_ID --data-dir data/real_mininet. Every check must print PASS.
8. Run live validation with the Ryu Python 3.9 environment: ~/venv-ryu/bin/python scripts/validate_live.py --data-dir data/real_mininet --output-dir artifacts/live. Confirm the command reports both model variants and writes artifacts/live/live_summary.md.

## Safety and failure handling

- Generate attack traffic only between the Mininet 10.0.0.x hosts. Do not use hping3 --flood. Keep spoofed traffic at or below 200 packets per second and all other attacks at or below 1,000 packets per second.
- Monitor memory with free -h. Keep Ryu running; Mininet cleanup can stop the controller if sudo mn -c is used.
- If a command fails, inspect the error, find and fix the root cause, then rerun. Do not weaken the checker or claim a pass without its PASS output.
- The collector CSV label is not ground truth. Preserve manifest_<run_id>.json for orchestrator ground truth and derive labels only from its attacker/victim IPs and attack time window.
- Never retrain a model or modify the dataset for this phase unless a model fails to load because of a version mismatch.
