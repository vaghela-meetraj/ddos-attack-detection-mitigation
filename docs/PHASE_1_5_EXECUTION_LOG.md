# Phase 1.5 Execution Log

## 2026-10-26 Pairflow diagnosis

### Baseline evidence from the Ubuntu VM

- Earlier live sanity runs succeeded at the application level for reverse ping (3/3 replies) and reverse HTTP (200), but the CSV gate reported Pairflow=0 for every row. The latest recorded sanity CSV had 3,085 rows and a varying flows feature; check_csv.py printed FAIL because Pairflow had no 1 values.
- The earlier full OVS dump showed client-to-victim IP flow entries and a priority-0 table-miss rule with actions=CONTROLLER. It showed no victim-to-client IP flow entries. These captures were made before the requested per-PacketIn and FlowStats logging was added, so they do not establish whether the reverse packets raised an exception, selected a wrong output port, or failed to reach PacketIn.
- No attack scenario or 12-run matrix was started after the sanity gate failed.

### Current diagnostic changes

- In controller/ryu_apps/stats_collector.py, PacketIn processing now records exceptions with logger.exception and emits one structured info line per PacketIn with dpid, ingress port, Ethernet/IP endpoints, protocol, chosen output port, and whether a flow was installed.
- The completed-flow-stats handler logs repr of the match field for up to five flows per datapath poll.
- These instrumentation changes are in the Windows repository. They have not yet been synchronized to the VM, run under Ryu, or verified by tests. The Pairflow gate has not been changed.

### Next required evidence and status

- Start the instrumented Ryu app in tmux on the VM. Run a two-host Mininet diagnostic with h1 pinging h2, a TCP iperf3 transfer h1-to-h2, and curl h1-to-h2 while capturing two OpenFlow 1.3 flow dumps five seconds apart and get-fail-mode for s1.
- Inspect Ryu logs for reverse PacketIn fields, exceptions, chosen output port, and installed-flow status. Inspect the five-flow match repr samples. Use that evidence to identify the failure before implementing a fix or writing a regression test.
- Then fix the root cause in this Windows repo, add a test that reproduces it, synchronize the fix and test to the VM, and rerun the real sanity scenario. Continue to B4 only after check_csv.py prints PASS.
- Current status: root cause and fix are not yet established. No test has been added for a hypothesized cause. No model work has started. No commit or push has been made.
