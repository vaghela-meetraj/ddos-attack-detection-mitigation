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
import re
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
    from mininet.cli import CLI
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

    class CLI:  # type: ignore
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass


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


def _has_drop_rule(flow_dump: str, host_ip: str) -> bool:
    """Return True if flow_dump contains an active drop rule matching exact host_ip."""
    pattern = re.compile(rf"\bnw_src={re.escape(host_ip)}(?:[,\s]|$)")
    for line in flow_dump.splitlines():
        if "actions=drop" in line and pattern.search(line):
            return True
    return False


class IoTCLI(CLI):
    """
    Enhanced Mininet CLI for IoT Edge testbed with automated ML defense inspection.
    Provides check, ping, attack, and status commands.
    """
    prompt = "mininet> "

    def do_check(self, line: str) -> None:
        """Verify reachability and SDN defense status for a host.
        Usage: check <hostname> [target]  (e.g., 'check h_sensor1' or 'check h_att1')
               check                      (checks h_sensor1 and h_att1)
        """
        args = line.strip().split()
        if not args:
            hosts_to_check = ["h_sensor1", "h_att1"]
        else:
            hosts_to_check = [args[0]]

        target_name = args[1] if len(args) > 1 else "h_server"
        target_node = self.mn.get(target_name)
        if not target_node:
            print(f"Error: Target '{target_name}' not found in topology.")
            return

        target_ip = target_node.IP()

        for hname in hosts_to_check:
            node = self.mn.get(hname)
            if not node:
                print(f"Error: Host '{hname}' not found.")
                continue

            host_ip = node.IP()
            print(f"\n[Test] Host: {hname} ({host_ip}) -> Target: {target_name} ({target_ip})")

            # Run 3 pings with 1s timeout
            ping_out = node.cmd(f"ping -c 3 -W 1 {target_ip}").strip()
            print(ping_out)

            # Query switch s1 flow table directly for active DROP rules
            s1 = self.mn.get("s1")
            flow_dump = s1.cmd("ovs-ofctl dump-flows s1 -O OpenFlow13") if s1 else ""
            is_blocked = _has_drop_rule(flow_dump, host_ip)

            if is_blocked:
                print(f"Defense Status: FLAGGED (DDoS Attack)")
                print(f"Mitigation: OpenFlow DROP rule active on switch s1 (traffic blocked at line rate)\n")
            else:
                if "0% packet loss" in ping_out:
                    print(f"Defense Status: ALLOWED (Normal Traffic)")
                    print(f"Mitigation: None (legitimate communication path active)\n")
                else:
                    print(f"Defense Status: UNREACHABLE (packet loss, not dropped by ML)\n")

    def do_ping(self, line: str) -> None:
        """Alias for check: ping target and show ML defense status.
        Usage: ping <hostname> [target] (e.g. 'ping h_sensor1')
        """
        if not line.strip():
            print("Usage: ping <hostname> [target] (e.g. 'ping h_sensor1')")
            return
        self.do_check(line)

    def do_attack(self, line: str) -> None:
        """Simulate DDoS attacks (SYN, UDP, ICMP, or all) and verify detection.
        Usage: attack syn      (TCP SYN flood from h_att1 to h_server :80)
               attack udp      (UDP flood from h_att2 to h_server :1883)
               attack icmp     (ICMP flood from h_att3 to h_server)
               attack all      (Runs all three attacks sequentially)
               attack [host]   (Custom attacker host, e.g. 'attack h_att1')
        """
        arg = line.strip().lower()
        if arg in ("", "syn", "h_att1"):
            tasks = [("h_att1", "TCP SYN Flood", "hping3 -S -p 80 -i u1000 -c 5000")]
        elif arg in ("udp", "h_att2"):
            tasks = [("h_att2", "UDP Flood", "hping3 --udp -p 1883 -i u1000 -c 5000")]
        elif arg in ("icmp", "ping", "h_att3"):
            tasks = [("h_att3", "ICMP Flood", "hping3 --icmp -i u1000 -c 5000")]
        elif arg == "all":
            tasks = [
                ("h_att1", "TCP SYN Flood", "hping3 -S -p 80 -i u1000 -c 5000"),
                ("h_att2", "UDP Flood", "hping3 --udp -p 1883 -i u1000 -c 5000"),
                ("h_att3", "ICMP Flood", "hping3 --icmp -i u1000 -c 5000"),
            ]
        else:
            tasks = [(arg, "Custom Flood", "hping3 -S -p 80 -i u1000 -c 5000")]

        target_node = self.mn.get("h_server")
        target_ip = target_node.IP() if target_node else "10.0.0.100"

        for attacker_name, attack_name, cmd_prefix in tasks:
            att_node = self.mn.get(attacker_name)
            if not att_node:
                print(f"Error: Node '{attacker_name}' not found.")
                continue

            att_ip = att_node.IP()
            print(f"\n[Attack] Dispatching {attack_name}: {attacker_name} ({att_ip}) -> h_server ({target_ip})")
            print(f"Rate: 1,000 pkts/s, Volume: 5,000 pkts, Command: {cmd_prefix} {target_ip}")

            att_node.cmd(f"{cmd_prefix} {target_ip} 2>&1")
            print("Traffic sent. Waiting 5s for SDN polling cycle...")
            import time
            time.sleep(5)

            # Check status
            self.do_check(f"{attacker_name} h_server")

    def do_status(self, _line: str) -> None:
        """Display security status table for all network hosts."""
        s1 = self.mn.get("s1")
        flow_dump = s1.cmd("ovs-ofctl dump-flows s1 -O OpenFlow13") if s1 else ""

        print(f"\n{'Host':<12} {'IP Address':<16} {'Role':<18} {'Defense Status'}")
        roles = {
            "h_sensor1": "IoT Sensor",
            "h_sensor2": "IoT Sensor",
            "h_sensor3": "IoT Sensor",
            "h_sensor4": "IoT Sensor",
            "h_camera1": "Video Streamer",
            "h_user1": "Home User",
            "h_server": "Edge Gateway",
            "h_att1": "Attacker Bot 1",
            "h_att2": "Attacker Bot 2",
            "h_att3": "Attacker Bot 3",
        }
        for h in self.mn.hosts:
            ip = h.IP()
            role = roles.get(h.name, "Host")
            is_blocked = _has_drop_rule(flow_dump, ip)
            if ip == "10.0.0.100":
                status = "PROTECTED GATEWAY"
            elif is_blocked:
                status = "BLOCKED (DROP RULE ACTIVE)"
            else:
                status = "ALLOWED (NORMAL)"
            print(f"{h.name:<12} {ip:<16} {role:<18} {status}")
        print()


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
    logger.info("Network active. Verifying baseline reachability...")
    net.pingAll()

    print("\nAvailable commands:")
    print("  attack syn       Launch TCP SYN flood from h_att1 (port 80)")
    print("  attack udp       Launch UDP flood from h_att2 (port 1883)")
    print("  attack icmp      Launch ICMP ping flood from h_att3")
    print("  attack all       Execute all three attacks sequentially")
    print("  check <host>     Verify connectivity and defense classification")
    print("  status           Display network security table\n")

    IoTCLI(net)
    net.stop()


if __name__ == "__main__":
    run_standalone_test()
