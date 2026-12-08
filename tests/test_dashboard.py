"""Unit and integration tests for the 6-switch IoT adaptive monitoring dashboard."""
import io
import json
import time
import unittest
from typing import Any, Dict, Tuple

from dashboard.ryu_demo_app import DashboardMonitorApp
from dashboard.server import DashboardEngine, create_handler
from dashboard.topology_6sw_iot import (
    HOST_SPECS,
    Demo6SwitchIoTTopo,
    build_primary_flow_rules,
)


def _invoke_handler(handler_cls: Any, method: str, path: str, body: Dict[str, Any] = None) -> Tuple[int, str]:
    """Invoke BaseHTTPRequestHandler subclass in-memory without binding a TCP port."""
    raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
    rfile = io.BytesIO(raw_body)
    wfile = io.BytesIO()

    class _FakeSocket:
        def makefile(self, mode: str, *_args: Any, **_kwargs: Any) -> io.BytesIO:
            return rfile if "r" in mode else wfile

        def sendall(self, data: bytes) -> None:
            wfile.write(data)

    # Instantiate without calling BaseHTTPRequestHandler.__init__ socket loop directly
    handler = handler_cls.__new__(handler_cls)
    handler.rfile = rfile
    handler.wfile = wfile
    handler.client_address = ("127.0.0.1", 12345)
    handler.server = None
    handler.requestline = f"{method} {path} HTTP/1.1"
    handler.command = method
    handler.path = path
    handler.request_version = "HTTP/1.1"
    handler.headers = {"Content-Length": str(len(raw_body)), "Content-Type": "application/json"}
    handler._headers_buffer = []

    if method == "GET":
        handler.do_GET()
    else:
        handler.do_POST()

    raw_resp = wfile.getvalue().decode("utf-8", errors="replace")
    header_part, _, payload_part = raw_resp.partition("\r\n\r\n")
    status_code = int(header_part.splitlines()[0].split()[1])
    return status_code, payload_part


class TestDashboardTopologyAndEngine(unittest.TestCase):
    """Validate 6-switch IoT topology, Ryu rule builder, and engine lifecycle."""

    def test_topology_has_6_switches_and_9_hosts(self) -> None:
        topo = Demo6SwitchIoTTopo()
        topo.build()
        self.assertEqual(len(topo.switches()), 6)
        self.assertEqual(len(topo.hosts()), len(HOST_SPECS))
        rules = build_primary_flow_rules()
        self.assertGreater(len(rules), 20)
        dpids = {r[0] for r in rules}
        self.assertEqual(dpids, {1, 2, 3, 6})

    def test_ryu_demo_app_command_flag_and_unblock(self) -> None:
        app = DashboardMonitorApp()
        app.apply_command({"seq": 1, "action": "strategy", "strategy": "threshold"})
        self.assertEqual(app.strategy, "threshold")
        app.apply_command({"seq": 2, "action": "flag_ip", "ip": "10.0.0.11", "reason": "SYN Flood"})
        self.assertIn("10.0.0.11", app.flagged_reasons)
        app.apply_command({"seq": 3, "action": "unblock_ip", "ip": "10.0.0.11"})
        self.assertNotIn("10.0.0.11", app.flagged_reasons)

    def test_engine_active_first_and_flagged_inactive_sorting(self) -> None:
        engine = DashboardEngine(live=False)
        snap0 = engine.get_state_snapshot()
        self.assertEqual(snap0["active_host_count"], 9)
        self.assertEqual(snap0["inactive_host_count"], 0)
        self.assertTrue(all(h["active"] for h in snap0["hosts"]))

        engine.flag_host("10.0.0.11", reason="SYN Flood Detected")
        snap1 = engine.get_state_snapshot()
        self.assertEqual(snap1["active_host_count"], 8)
        self.assertEqual(snap1["inactive_host_count"], 1)
        self.assertTrue(all(h["active"] for h in snap1["hosts"][:8]))
        self.assertFalse(snap1["hosts"][-1]["active"])
        self.assertEqual(snap1["hosts"][-1]["ip"], "10.0.0.11")
        self.assertEqual(snap1["hosts"][-1]["status"], "INACTIVE")

        with self.assertRaises(ValueError):
            engine.flag_host("10.0.0.100")

        engine.unblock_host("10.0.0.11")
        snap2 = engine.get_state_snapshot()
        self.assertEqual(snap2["active_host_count"], 9)
        self.assertEqual(snap2["inactive_host_count"], 0)

    def test_http_endpoints_and_attack_auto_flag(self) -> None:
        engine = DashboardEngine(live=False)
        engine.set_strategy("fixed_0.5")
        engine.start()
        handler_cls = create_handler(engine)
        try:
            code, html = _invoke_handler(handler_cls, "GET", "/")
            self.assertEqual(code, 200)
            self.assertIn("Adaptive SDN Monitoring", html)
            self.assertIn("Monitoring Strategy", html)
            self.assertNotIn("sendForm", html)
            self.assertNotIn("Traffic Patterns (Track 2)", html)
            self.assertNotIn("Attack Launcher", html)
            self.assertNotIn("timelineChart", html)
            self.assertNotIn("Avg Ping RTT", html)

            code_css, css = _invoke_handler(handler_cls, "GET", "/style.css")
            self.assertEqual(code_css, 200)
            self.assertIn("--bg: #ffffff", css)
            self.assertIn("flow-dots", css)

            code_js, js = _invoke_handler(handler_cls, "GET", "/app.js")
            self.assertEqual(code_js, 200)
            self.assertIn("renderTopology", js)
            self.assertIn("buildFlowPoints", js)
            self.assertNotIn("drawPortBadge", js)
            self.assertNotIn("SWITCH_PORTS", js)
            self.assertIn("triggerHostAttack", js)
            self.assertIn("TCP Flood", js)
            self.assertIn("UDP Flood", js)
            self.assertIn("ICMP Flood", js)

            code_send, body_send = _invoke_handler(
                handler_cls, "POST", "/api/send",
                {"src": "h_sensor1", "dst": "h3", "protocol": "udp", "rate_mbps": 4.0, "duration": 10},
            )
            self.assertEqual(code_send, 200)
            self.assertTrue(json.loads(body_send)["ok"])

            code_pat, body_pat = _invoke_handler(handler_cls, "POST", "/api/pattern", {"pattern": "burst"})
            self.assertEqual(code_pat, 200)
            self.assertTrue(json.loads(body_pat)["ok"])

            # Launch TCP, UDP, and ICMP attacks from three distinct hosts (s1 + s6)
            for src_host, method in (("h_att1", "tcp"), ("h_sensor2", "udp"), ("h3", "icmp")):
                code_atk, body_atk = _invoke_handler(
                    handler_cls, "POST", "/api/attack",
                    {"method": method, "src": src_host, "dst": "h_server"},
                )
                self.assertEqual(code_atk, 200)
                self.assertTrue(json.loads(body_atk)["ok"])

            time.sleep(0.95)
            code_state, body_state = _invoke_handler(handler_cls, "GET", "/api/state")
            self.assertEqual(code_state, 200)
            snap = json.loads(body_state)
            self.assertEqual(snap["inactive_host_count"], 3)
            inactive_ips = {h["ip"] for h in snap["hosts"] if not h["active"]}
            self.assertEqual(inactive_ips, {"10.0.0.11", "10.0.0.2", "10.0.0.3"})
            self.assertTrue(all(h["active"] for h in snap["hosts"][:6]))
            self.assertTrue(all(h["status"] == "INACTIVE" for h in snap["hosts"][6:]))

            # One-click restore single host + one-click reset restores all immediately
            code_ub, _ = _invoke_handler(handler_cls, "POST", "/api/unblock", {"ip": "10.0.0.11"})
            self.assertEqual(code_ub, 200)
            snap_after_ub = json.loads(_invoke_handler(handler_cls, "GET", "/api/state")[1])
            self.assertEqual(snap_after_ub["inactive_host_count"], 2)

            code_rst, _ = _invoke_handler(handler_cls, "POST", "/api/reset", {})
            self.assertEqual(code_rst, 200)
            snap_after_rst = json.loads(_invoke_handler(handler_cls, "GET", "/api/state")[1])
            self.assertEqual(snap_after_rst["inactive_host_count"], 0)
            self.assertEqual(snap_after_rst["total_messages"], 0)
        finally:
            engine.stop()

    def test_live_step_ignores_stale_ack_seq_after_reset_or_restore(self) -> None:
        import os
        import tempfile
        import dashboard.server as srv

        tmp_state = tempfile.NamedTemporaryFile(delete=False)
        tmp_cmd = tempfile.NamedTemporaryFile(delete=False)
        tmp_state.close()
        tmp_cmd.close()
        old_state_path, old_cmd_path = srv.STATE_PATH, srv.CMD_PATH
        srv.STATE_PATH, srv.CMD_PATH = tmp_state.name, tmp_cmd.name
        try:
            engine = DashboardEngine(live=True)
            engine.flag_host("10.0.0.11", reason="SYN Flood")
            self.assertEqual(engine._cmd_seq, 1)

            # Stale Ryu state with ack_seq=0 still shows 10.0.0.11 blocked
            with open(tmp_state.name, "w", encoding="utf-8") as fh:
                json.dump({"ack_seq": 0, "blocked_ips": {"10.0.0.11": "SYN Flood"}, "total_messages": 42}, fh)

            # User clicks Restore Active -> _cmd_seq becomes 2
            engine.unblock_host("10.0.0.11")
            self.assertEqual(engine._cmd_seq, 2)
            engine._step_live(time.monotonic())
            # Must NOT revert back to INACTIVE from stale ack_seq=0 file!
            snap = engine.get_state_snapshot()
            self.assertEqual(snap["inactive_host_count"], 0)

            # Once Ryu publishes ack_seq=2 with cleared blocked_ips, live state syncs cleanly
            with open(tmp_state.name, "w", encoding="utf-8") as fh:
                json.dump({"ack_seq": 2, "blocked_ips": {}, "total_messages": 48}, fh)
            engine._step_live(time.monotonic())
            snap2 = engine.get_state_snapshot()
            self.assertEqual(snap2["inactive_host_count"], 0)
            self.assertEqual(snap2["total_messages"], 48)
        finally:
            srv.STATE_PATH, srv.CMD_PATH = old_state_path, old_cmd_path
            for p in (tmp_state.name, tmp_cmd.name):
                if os.path.exists(p):
                    os.remove(p)


if __name__ == "__main__":
    unittest.main()
