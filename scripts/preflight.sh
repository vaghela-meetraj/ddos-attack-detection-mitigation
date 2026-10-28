#!/usr/bin/env bash
set -u
fail=0
check() { label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS: $label"; else echo "FAIL: $label"; fail=1; fi; }
repo="$(cd "$(dirname "$0")/.." && pwd)"
venv="$HOME/venv-ryu"
check "~/venv-ryu exists" test -x "$venv/bin/python"
check "ryu-manager runs in venv" test -x "$venv/bin/ryu-manager"
check "system Python imports Mininet" python3 -c 'import mininet'
check "hping3 installed" command -v hping3
check "iperf3 installed" command -v iperf3
check "ovs-vsctl installed" command -v ovs-vsctl
check "Open vSwitch service active" systemctl is-active --quiet openvswitch-switch
if test -x "$venv/bin/python"; then
  if "$venv/bin/python" -c 'import joblib; joblib.load("artifacts/kaggle/best_model.joblib")' >/dev/null 2>&1; then echo "PASS: 18-feature model loads in venv"; else echo "FAIL: 18-feature model loads in venv"; fail=1; fi
  if "$venv/bin/python" -c 'import joblib,os; paths=["artifacts/kaggle/lightgbm_robust.joblib","artifacts/kaggle/best_model_16feat.joblib","artifacts/kaggle/lightgbm_16feat.joblib","artifacts/kaggle/lightgbm_robust.pkl"]; path=next((p for p in paths if os.path.isfile(p)),None); assert path; joblib.load(path)' >/dev/null 2>&1; then echo "PASS: 16-feature model loads in venv"; else echo "FAIL: 16-feature model loads in venv (artifact missing or incompatible)"; fail=1; fi
else
  echo "FAIL: model load checks skipped; venv missing"; fail=1
fi
if ss -ltn 2>/dev/null | grep -q ':6653'; then echo "INFO: TCP port 6653 is listening"; else echo "INFO: TCP port 6653 is not listening (start Ryu before live runs)"; fi
free -h
if test -d "$repo/data/real_mininet" && test -w "$repo/data/real_mininet"; then echo "PASS: data/real_mininet exists and is writable"; else echo "FAIL: data/real_mininet missing or not writable"; fail=1; fi
exit "$fail"
