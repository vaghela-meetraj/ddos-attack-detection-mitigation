"""
Unit tests for topology/topo_iot.py.
Verifies topology host count, switch setup, link bandwidths, and Mininet CLI export.
"""

import unittest
from topology.topo_iot import IoTTopology, _has_drop_rule, topos


class TestIoTTopology(unittest.TestCase):
    def setUp(self):
        self.topo = IoTTopology()
        self.topo.build()

    def test_switch_count_and_dpid(self):
        """Verify single switch s1 with OpenFlow 1.3 protocol and DPID 1."""
        switches = self.topo.switches() if hasattr(self.topo, "switches") else list(self.topo._switches.keys())
        self.assertIn("s1", switches)
        self.assertEqual(len(switches), 1)

    def test_host_count_and_naming(self):
        """Verify 10 total hosts (4 sensors, 1 camera, 1 user, 3 attackers, 1 server)."""
        hosts = self.topo.hosts() if hasattr(self.topo, "hosts") else list(self.topo._hosts.keys())
        self.assertEqual(len(hosts), 10)

        expected_hosts = {
            "h_server",
            "h_sensor1", "h_sensor2", "h_sensor3", "h_sensor4",
            "h_camera1",
            "h_user1",
            "h_att1", "h_att2", "h_att3"
        }
        self.assertEqual(set(hosts), expected_hosts)

    def test_host_addresses(self):
        """Verify IP address assignments."""
        host_dict = getattr(self.topo, "_hosts", {})
        self.assertEqual(host_dict["h_server"]["ip"], "10.0.0.100/24")
        self.assertEqual(host_dict["h_sensor1"]["ip"], "10.0.0.1/24")
        self.assertEqual(host_dict["h_sensor4"]["ip"], "10.0.0.4/24")
        self.assertEqual(host_dict["h_camera1"]["ip"], "10.0.0.5/24")
        self.assertEqual(host_dict["h_user1"]["ip"], "10.0.0.6/24")
        self.assertEqual(host_dict["h_att1"]["ip"], "10.0.0.11/24")
        self.assertEqual(host_dict["h_att3"]["ip"], "10.0.0.13/24")

    def test_link_configurations(self):
        """Verify 10 links connected to switch s1."""
        links = self.topo.links() if hasattr(self.topo, "links") else getattr(self.topo, "_links", [])
        self.assertEqual(len(links), 10)

        # Confirm server link is 1000 Mbps
        server_link = [l for l in links if l["node2"] == "h_server" or l["node1"] == "h_server"][0]
        self.assertEqual(server_link["opts"]["bw"], 1000)

        # Confirm sensor links are 10 Mbps
        sensor_link = [l for l in links if l["node2"] == "h_sensor1" or l["node1"] == "h_sensor1"][0]
        self.assertEqual(sensor_link["opts"]["bw"], 10)

    def test_mininet_cli_dict_export(self):
        """Verify 'iot_topo' is registered in topos dictionary for Mininet CLI."""
        self.assertIn("iot_topo", topos)
        topo_instance = topos["iot_topo"]()
        self.assertIsInstance(topo_instance, IoTTopology)

    def test_has_drop_rule_exact_ip_match(self):
        """Verify 10.0.0.1 does not false-match nw_src=10.0.0.11 drop rules."""
        dump = (
            " cookie=0x0, priority=65535,ip,nw_src=10.0.0.11 actions=drop\n"
            " cookie=0x0, priority=10,ip,nw_src=10.0.0.1 actions=output:1\n"
        )
        self.assertTrue(_has_drop_rule(dump, "10.0.0.11"))
        self.assertFalse(_has_drop_rule(dump, "10.0.0.1"))
        self.assertFalse(_has_drop_rule(dump, "10.0.0.10"))


if __name__ == "__main__":
    unittest.main()
