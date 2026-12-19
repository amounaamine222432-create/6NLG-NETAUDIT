"""Phase 3.1: semantic corner cases, independent of the CIS audit engine.

Run: python -m unittest discover -s tests_integration -p 'test_phase3_1_limites.py' -v
"""

import unittest

from cli import normalize
from parser.run_ttp import extract


def records(source):
    return extract(source, official=False)["records"]


class Phase31Limits(unittest.TestCase):
    def test_global_http_negation_last_command(self):
        source = "hostname EDGE\nip http server\nno ip http server\n"
        self.assertEqual(normalize(source)["system"]["management"]["http"]["enabled"], False)
        self.assertEqual(records(source)[3]["rule"], "services_http_off")

    def test_global_source_routing_negation(self):
        source = "hostname EDGE\nno ip source-route\n"
        self.assertEqual(normalize(source)["system"]["ip_services"]["source_routing"], False)

    def test_ip_address_deleted_then_redefined(self):
        source = ("hostname EDGE\ninterface GigabitEthernet0/0\n"
                  " ip address 192.0.2.1 255.255.255.0\n"
                  " no ip address\n"
                  " ip address 192.0.2.2 255.255.255.0\n")
        parsed = records(source)
        self.assertEqual(parsed[4]["rule"], "if_no_ipv4")
        address = normalize(source)["interfaces"][0]["ipv4"]["addresses"]
        self.assertEqual([(item["address"], item["prefix_length"]) for item in address],
                         [("192.0.2.2", 24)])

    def test_ip_address_explicitly_deleted(self):
        source = ("hostname EDGE\ninterface GigabitEthernet0/0\n"
                  " ip address 192.0.2.1 255.255.255.0\n no ip address\n")
        addresses = normalize(source)["interfaces"][0]["ipv4"]["addresses"]
        self.assertEqual(addresses, [])

    def test_wrong_context_does_not_trigger_global_ssh(self):
        source = "hostname EDGE\ninterface GigabitEthernet0/0\n ip ssh version 2\n"
        parsed = records(source)
        self.assertNotIn(3, parsed, "A global SSH command nested in interface must not be accepted")

    def test_overlapping_vty_ranges_are_preserved_for_resolution(self):
        source = ("hostname EDGE\nline vty 0 4\n transport input telnet\n"
                  "line vty 2 3\n transport input ssh\n")
        parsed = records(source)
        self.assertEqual(parsed[3]["context_lines"], [2])
        self.assertEqual(parsed[5]["context_lines"], [4])
        lines = normalize(source)["system"]["management"]["lines"]
        self.assertEqual({line["name"] for line in lines}, {"vty 0 4", "vty 2 3"})
        # This only checks that source blocks are retained. Evaluating the effective
        # SSH/Telnet state *per VTY number* is a separate unresolved requirement.


if __name__ == "__main__":
    unittest.main()
