"""Regression checks for safe traffic helper cleanup."""
import re
import subprocess
import unittest
from pathlib import Path

from traffic_gen import run_traffic_matrix as runner

ROOT = Path(__file__).resolve().parents[1]


class FakeProcess:
    def __init__(self, wait_times_out=False):
        self.wait_times_out = wait_times_out
        self.terminate_calls = 0
        self.kill_calls = 0
        self.returncode = None

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminate_calls += 1
        if not self.wait_times_out:
            self.returncode = 0

    def wait(self, timeout=None):
        if self.wait_times_out and self.kill_calls == 0:
            raise subprocess.TimeoutExpired("fake", timeout)
        self.returncode = 0
        return self.returncode

    def kill(self):
        self.kill_calls += 1
        self.returncode = -9


class FakeHost:
    def __init__(self):
        self.started = []

    def popen(self, argv, **kwargs):
        proc = FakeProcess(wait_times_out=(argv[-1] == "slow"))
        self.started.append((argv, kwargs, proc))
        return proc


class TrafficCleanupTests(unittest.TestCase):
    def test_traffic_scripts_never_kill_python_by_name(self):
        forbidden = re.compile(r"\b(?:killall|pkill)\b[^\n]*\bpython(?:[0-9.]*)?\b", re.IGNORECASE)
        for path in (ROOT / "traffic_gen").glob("*.py"):
            with self.subTest(path=path):
                self.assertIsNone(forbidden.search(path.read_text(encoding="utf-8")))

    def test_cleanup_terminates_only_recorded_handles(self):
        host = FakeHost()
        tracked = []
        normal = runner._popen(host, tracked, ["helper", "normal"])
        escalated = runner._popen(host, tracked, ["helper", "slow"])
        untracked = host.popen(["helper", "untracked"])

        runner.terminate_processes(tracked)

        self.assertEqual(normal.terminate_calls, 1)
        self.assertEqual(normal.kill_calls, 0)
        self.assertEqual(escalated.terminate_calls, 1)
        self.assertEqual(escalated.kill_calls, 1)
        self.assertEqual(untracked.terminate_calls, 0)
        self.assertEqual(untracked.kill_calls, 0)


if __name__ == "__main__":
    unittest.main()
