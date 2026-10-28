# Phase 1.5 Mininet traffic runs

Run all commands from the repository root on the Ubuntu VM. Start Ryu once in a separate terminal and keep it running for sanity, one-attack, and the full matrix.

    source ~/venv-ryu/bin/activate
    ryu-manager controller/ryu_apps/stats_collector.py

In a second terminal, use system Python and run the checks in order:

    cd ~/ddos-attack-detection-mitigation
    bash scripts/preflight.sh
    sudo python3 traffic_gen/run_traffic_matrix.py --list
    sudo python3 traffic_gen/run_traffic_matrix.py --sanity
    sudo chown -R "$USER:$USER" data/real_mininet
    python3 scripts/check_csv.py data/real_mininet/sanity_benign.csv
    sudo python3 traffic_gen/run_traffic_matrix.py --list
    sudo python3 traffic_gen/run_traffic_matrix.py --only run_04_syn_flood_high
    sudo chown -R "$USER:$USER" data/real_mininet
    python3 scripts/check_csv.py data/real_mininet/run_04_syn_flood_high.csv
    python3 scripts/check_run.py run_04_syn_flood_high
    sudo python3 traffic_gen/run_all.py --pause 20
    sudo chown -R "$USER:$USER" data/real_mininet
    for f in data/real_mininet/run_*.csv; do echo "== $f"; python3 scripts/check_csv.py "$f" | tail -3; done
    for r in $(ls data/real_mininet/manifest_*.json | sed 's/.*manifest_//;s/.json//'); do python3 scripts/check_run.py "$r" | tail -1; done
    source ~/venv-ryu/bin/activate
    python scripts/validate_live.py
    cat artifacts/live/live_summary.md

The matrix caps non-spoofed traffic at 1000 packets/s and spoofed traffic at 200 packets/s. Spoofed source addresses remain within 10.0.0.x. No command uses hping3 flood mode.
