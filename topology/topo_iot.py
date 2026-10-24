#!/usr/bin/env python3
"""
Mininet IoT Network Topology for DDoS Detection & Mitigation (Phase 1.5).
Defines a Smart Home / Industrial IoT edge deployment with:
  - 4 Periodic IoT sensors (MQTT/CoAP telemetry)
  - 1 Continuous video surveillance camera (RTSP/UDP)
  - 1 Smart-home user client (bursty HTTP requests)
  - 3 External/compromised attacker bots
  - 1 Central edge gateway / victim server (HTTP :80, MQTT :1883)
  - 1 OpenFlow 1.3 switch connected to remote Ryu controller
"""

import logging
import sys
from typing import Any, Dict, List

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [IoTTopology] %(message)s"
)
logger = logging.getLogger("IoTTopology")

# Fallback base class if Mininet is not installed (e.g., in Windows dev/test environments)
try:
    from mininet.topo import Topo
    MININET_AVAILABLE = True
except ImportError:
    MININET_AVAILABLE = False

    class Topo:  # type: ignore
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self._hosts: Dict[str, Dict[str, Any]] = {}
            self._switches: Dict[str, Dict[str, Any]] = {}
            self._links: List[Dict[str, Any]] = []

        def addHost(self, name: str, **opts: Any) -> str:
            self._hosts[name] = opts
            return name

        def addSwitch(self, name: str, **opts: Any) -> str:
            self._switches[name] = opts
            return name

        def addLink(self, node1: str, node2: str, **opts: Any) -> None:
            self._links.append({"node1": node1, "node2": node2, "opts": opts})

        def hosts(self) -> List[str]:
            return list(self._hosts.keys())

        def switches(self) -> List[str]:
            return list(self._switches.keys())

        def links(self) -> List[Dict[str, Any]]:
            return self._links


class IoTTopology(Topo):
    """
    Mininet Topology implementing the Phase 1.5 Smart IoT testbed.
    """

    def build(self, **_opts: Any) -> None:
        """Construct the topology elements, assign static IP/MACs, and configure links."""
        logger.info("Building IoT Edge Mininet Topology...")

        # 1. Add OpenFlow 1.3 Core Switch (DPID 1)
        s1 = self.addSwitch("s1", dpid="0000000000000001", protocols="OpenFlow13")

        # 2. Add Victim Server (Edge Gateway)
        # Services: HTTP (:80), MQTT (:1883)
        h_server = self.addHost(
            "h_server",
            ip="10.0.0.100/24",
            mac="00:00:00:00:00:64",
            defaultRoute="via 10.0.0.100"
        )
        self.addLink(s1, h_server, bw=1000, delay="1ms", loss=0, max_queue_size=1000)

        # 3. Add 4 Periodic IoT Sensors (MQTT/CoAP telemetry)
        sensor_configs = [
            ("h_sensor1", "10.0.0.1/24", "00:00:00:00:00:01"),
            ("h_sensor2", "10.0.0.2/24", "00:00:00:00:00:02"),
            ("h_sensor3", "10.0.0.3/24", "00:00:00:00:00:03"),
            ("h_sensor4", "10.0.0.4/24", "00:00:00:00:00:04"),
        ]
        for name, ip, mac in sensor_configs:
            h = self.addHost(name, ip=ip, mac=mac)
            # Lightweight IoT link: 10 Mbps bandwidth, 5ms latency
            self.addLink(s1, h, bw=10, delay="5ms", loss=0, max_queue_size=100)

        # 4. Add Video Surveillance Streaming Camera (Continuous UDP stream)
        h_camera = self.addHost("h_camera1", ip="10.0.0.5/24", mac="00:00:00:00:00:05")
        # Steady streaming link: 100 Mbps bandwidth, 2ms latency
        self.addLink(s1, h_camera, bw=100, delay="2ms", loss=0, max_queue_size=500)

        # 5. Add Smart Home User (Bursty browsing traffic)
        h_user = self.addHost("h_user1", ip="10.0.0.6/24", mac="00:00:00:00:00:06")
        self.addLink(s1, h_user, bw=100, delay="2ms", loss=0, max_queue_size=500)

        # 6. Add 3 Attacker Bots (External / Compromised nodes)
        attacker_configs = [
            ("h_att1", "10.0.0.11/24", "00:00:00:00:00:0b"),
            ("h_att2", "10.0.0.12/24", "00:00:00:00:00:0c"),
            ("h_att3", "10.0.0.13/24", "00:00:00:00:00:0d"),
        ]
        for name, ip, mac in attacker_configs:
            h = self.addHost(name, ip=ip, mac=mac)
            # Attack pipe: 100 Mbps, 1ms latency
            self.addLink(s1, h, bw=100, delay="1ms", loss=0, max_queue_size=1000)

        logger.info(
            "Topology built successfully: 1 switch, %d hosts, %d links.",
            len(self.hosts()) if hasattr(self, "hosts") else 9,
            len(self.links()) if hasattr(self, "links") else 9
        )


# Allow Mininet CLI execution via: mn --custom topology/topo_iot.py --topo iot_topo
topos = {"iot_topo": (lambda: IoTTopology())}


def run_standalone_test() -> None:
    """Run an interactive Mininet session if executed directly on Linux."""
    if not MININET_AVAILABLE:
        logger.warning("Mininet is not installed in this environment. Instantiating Topo object for syntax validation.")
        topo = IoTTopology()
        topo.build()
        logger.info("Topo validation complete.")
        return

    from mininet.net import Mininet
    from mininet.node import RemoteController, OVSSwitch
    from mininet.link import TCLink
    from mininet.cli import CLI

    topo = IoTTopology()
    net = Mininet(
        topo=topo,
        switch=OVSSwitch,
        controller=lambda name: RemoteController(name, ip="127.0.0.1", port=6653),
        link=TCLink,
        autoSetMacs=True
    )

    logger.info("Starting Mininet network with RemoteController at 127.0.0.1:6653...")
    net.start()
    logger.info("Network is active. Testing pingAll...")
    net.pingAll()
    CLI(net)
    net.stop()


if __name__ == "__main__":
    run_standalone_test()
