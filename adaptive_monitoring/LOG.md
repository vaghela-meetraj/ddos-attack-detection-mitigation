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
- No Mininet/Ryu/traffic run has been started yet. Remaining before a live smoke: runner, independent interface sampler, outputs/checks/demo kit, review controller metrics, and perform the network gate and three burst smoke runs.
