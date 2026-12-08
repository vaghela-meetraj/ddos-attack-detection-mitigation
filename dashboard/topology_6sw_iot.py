"""Six-switch two-path IoT topology with deterministic port numbering (Python 3.9).

Combines the 6-switch dual-path core from Track 2 (s1-s2-s3-s6 primary bottleneck,
s1-s4-s5-s6 alternate path) with IoT edge nodes on s1 and gateway/receivers on s6.
"""
import logging
from typing import Any, Dict, List, Tuple

logger = logging.getLogger(__name__)

try:
    from mininet.topo import Topo
    MININET_AVAILABLE = True
except ImportError:
    MININET_AVAILABLE = False

    class Topo:  # type: ignore
        """Minimal fallback Topo stub when Mininet is absent (e.g., Windows/macOS)."""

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


# Authoritative host definitions for both Mininet live mode and UI topology rendering
HOST_SPECS: List[Dict[str, Any]] = [
    {"name": "h_sensor1", "ip": "10.0.0.1", "mac": "00:00:00:00:00:01", "switch": "s1", "port": 1, "role": "IoT Sensor 1", "kind": "legitimate"},
    {"name": "h_sensor2", "ip": "10.0.0.2", "mac": "00:00:00:00:00:02", "switch": "s1", "port": 2, "role": "IoT Sensor 2", "kind": "legitimate"},
    {"name": "h_camera1", "ip": "10.0.0.5", "mac": "00:00:00:00:00:05", "switch": "s1", "port": 3, "role": "Video Camera", "kind": "legitimate"},
    {"name": "h_att1",    "ip": "10.0.0.11", "mac": "00:00:00:00:00:0b", "switch": "s1", "port": 4, "role": "Bot 1 (SYN/Burst)", "kind": "attacker"},
    {"name": "h_att2",    "ip": "10.0.0.12", "mac": "00:00:00:00:00:0c", "switch": "s1", "port": 5, "role": "Bot 2 (UDP)", "kind": "attacker"},
    {"name": "h_att3",    "ip": "10.0.0.13", "mac": "00:00:00:00:00:0d", "switch": "s1", "port": 6, "role": "Bot 3 (ICMP)", "kind": "attacker"},
    {"name": "h3",        "ip": "10.0.0.3", "mac": "00:00:00:00:00:03", "switch": "s6", "port": 1, "role": "iPerf3 Receiver", "kind": "legitimate"},
    {"name": "h4",        "ip": "10.0.0.4", "mac": "00:00:00:00:00:04", "switch": "s6", "port": 2, "role": "Ping Target", "kind": "legitimate"},
    {"name": "h_server",  "ip": "10.0.0.100", "mac": "00:00:00:00:00:64", "switch": "s6", "port": 3, "role": "Edge Gateway (Protected)", "kind": "protected"},
]

# Switch port numbers after host links:
# s1: hosts 1..6, s1->s2 = port 7, s1->s4 = port 8
# s6: hosts 1..3, s3->s6 = port 4, s5->s6 = port 5
# s2: s1->s2 = port 1, s2->s3 (bottleneck) = port 2
# s3: s2->s3 = port 1, s3->s6 = port 2
# s4: s1->s4 = port 1, s4->s5 = port 2
# s5: s4->s5 = port 1, s5->s6 = port 2
PRIMARY_SWITCH_LINKS: Tuple[Tuple[str, str], ...] = (("s1", "s2"), ("s2", "s3"), ("s3", "s6"))
ALTERNATE_SWITCH_LINKS: Tuple[Tuple[str, str], ...] = (("s1", "s4"), ("s4", "s5"), ("s5", "s6"))
BOTTLENECK_DPID = 2
BOTTLENECK_PORT = 2
BOTTLENECK_IFACE = "s2-eth2"


def build_primary_flow_rules() -> List[Tuple[int, int, str, int]]:
    """Return proactive (dpid, in_port, dst_ip, out_port) forwarding tuples on s1-s2-s3-s6."""
    rules: List[Tuple[int, int, str, int]] = []
    s1_hosts = [h for h in HOST_SPECS if h["switch"] == "s1"]
    s6_hosts = [h for h in HOST_SPECS if h["switch"] == "s6"]

    # s1 -> s6 hosts (via s1:p7 -> s2:p1/p2 -> s3:p1/p2 -> s6:p4 -> host)
    for dst_h in s6_hosts:
        dst_ip = str(dst_h["ip"])
        dst_port = int(dst_h["port"])
        for src_h in s1_hosts:
            rules.append((1, int(src_h["port"]), dst_ip, 7))
        rules.append((2, 1, dst_ip, 2))
        rules.append((3, 1, dst_ip, 2))
        rules.append((6, 4, dst_ip, dst_port))

    # s6 -> s1 hosts (via s6:p4 -> s3:p2/p1 -> s2:p2/p1 -> s1:p7 -> host)
    for dst_h in s1_hosts:
        dst_ip = str(dst_h["ip"])
        dst_port = int(dst_h["port"])
        for src_h in s6_hosts:
            rules.append((6, int(src_h["port"]), dst_ip, 4))
        rules.append((3, 2, dst_ip, 1))
        rules.append((2, 2, dst_ip, 1))
        rules.append((1, 7, dst_ip, dst_port))

    # Intra-switch s1 <-> s1 and s6 <-> s6 direct reachability
    for src_h in s1_hosts:
        for dst_h in s1_hosts:
            if src_h["name"] != dst_h["name"]:
                rules.append((1, int(src_h["port"]), str(dst_h["ip"]), int(dst_h["port"])))
    for src_h in s6_hosts:
        for dst_h in s6_hosts:
            if src_h["name"] != dst_h["name"]:
                rules.append((6, int(src_h["port"]), str(dst_h["ip"]), int(dst_h["port"])))

    return rules


class Demo6SwitchIoTTopo(Topo):
    """Create 6-switch dual-path topology with 6 edge hosts on s1 and 3 core hosts on s6."""

    def build(self, bw_mbps: float = 10.0, delay: str = "2ms") -> None:
        """Build switches, host links (first for deterministic ports), and switch links."""
        switches: Dict[str, str] = {}
        for number in range(1, 7):
            name = "s%d" % number
            switches[name] = self.addSwitch(
                name,
                dpid="%016x" % number,
                protocols="OpenFlow13",
                failMode="secure",
            )

        for spec in HOST_SPECS:
            self.addHost(str(spec["name"]), ip="%s/24" % spec["ip"], mac=str(spec["mac"]))

        # Add host links in exact HOST_SPECS order so s1 ports 1..6 and s6 ports 1..3 are deterministic
        for spec in HOST_SPECS:
            self.addLink(
                switches[str(spec["switch"])],
                str(spec["name"]),
                bw=bw_mbps,
                delay=delay,
            )

        for left, right in PRIMARY_SWITCH_LINKS + ALTERNATE_SWITCH_LINKS:
            self.addLink(switches[left], switches[right], bw=bw_mbps, delay=delay)

        logger.info("Built Demo6SwitchIoTTopo: 6 switches, %d hosts", len(HOST_SPECS))


topos = {"demo_6sw_iot": lambda: Demo6SwitchIoTTopo()}
