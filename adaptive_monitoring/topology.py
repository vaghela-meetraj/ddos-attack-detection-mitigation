"""Six-switch two-path topology; alternate path is reserved for future policies."""
from mininet.topo import Topo


class AdaptiveTopo(Topo):
    """Create h1/h2 at s1, h3/h4 at s6, and two parallel switch paths."""

    def build(self, bw_mbps: float = 10.0, delay: str = "2ms"):
        switches = {}
        for number in range(1, 7):
            name = "s%d" % number
            switches[name] = self.addSwitch(
                name, dpid="%016x" % number, protocols="OpenFlow13", failMode="secure"
            )
        hosts = {}
        for name, address in (("h1", "10.0.0.1/24"), ("h2", "10.0.0.2/24"),
                              ("h3", "10.0.0.3/24"), ("h4", "10.0.0.4/24")):
            hosts[name] = self.addHost(name, ip=address)
        # Host links first ensure switch port numbering is deterministic.
        for switch, host in (("s1", "h1"), ("s1", "h2"), ("s6", "h3"), ("s6", "h4")):
            self.addLink(switches[switch], hosts[host], bw=bw_mbps, delay=delay)
        primary = (("s1", "s2"), ("s2", "s3"), ("s3", "s6"))
        alternate = (("s1", "s4"), ("s4", "s5"), ("s5", "s6"))
        for left, right in primary + alternate:
            self.addLink(switches[left], switches[right], bw=bw_mbps, delay=delay)


topos = {"adaptive": lambda: AdaptiveTopo()}
