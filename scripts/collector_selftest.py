#!/usr/bin/env python3
"""
scripts/collector_selftest.py

Standalone selftest for controller/ryu_apps/stats_collector.py.
Feeds fake flow-stat objects through the pure module-level functions and
the StatsFeatureEngine, writes a real CSV in the correct schema, and
verifies the output — all without Ryu.

Run from the project root:
    python scripts/collector_selftest.py
Or via the main module flag:
    python controller/ryu_apps/stats_collector.py --selftest
"""

import sys
import os

# Allow running from project root without installing the package
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from controller.ryu_apps.stats_collector import _selftest

if __name__ == "__main__":
    _selftest()
