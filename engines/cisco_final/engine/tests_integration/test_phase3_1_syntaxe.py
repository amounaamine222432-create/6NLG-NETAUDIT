"""Phase 3.1: context, negation and source ordering regression checks.

Run with: python -m unittest discover -s tests_integration -p 'test_phase3_1*.py' -v
Requires the teammate's TTP dependencies. Does not test CIS policy compliance.
"""

import unittest

from parser.inventory import inventory
from parser.run_ttp import extract


def captures(config):
    return extract(config, official=False)


class SyntaxDependencyTests(unittest.TestCase):
    def test_interface_context_and_negation(self):
        result = captures("hostname EDGE\ninterface GigabitEthernet0/0\n shutdown\n no shutdown\n shutdown\n")
        observed = {n: (v["rule"], v["context_lines"])
                    for n, v in result["records"].items()}
        self.assertEqual(observed[3], ("if_shutdown", [2]))
        self.assertEqual(observed[4], ("if_no_shutdown", [2]))
        self.assertEqual(observed[5], ("if_shutdown", [2]))

    def test_vty_transport_attaches_to_its_own_range(self):
        result = captures("line vty 0 4\n transport input ssh\nline vty 5 15\n transport input telnet\n")
        observed = {n: v for n, v in result["records"].items()}
        self.assertEqual(observed[2]["context_lines"], [1])
        self.assertEqual(observed[4]["context_lines"], [3])

    def test_top_level_command_is_not_child_of_interface(self):
        nodes = inventory("interface GigabitEthernet0/0\n shutdown\nhostname EDGE\n")
        self.assertEqual(nodes[2].root, 1)
        self.assertIsNone(nodes[3].parent)

    def test_no_ip_source_route_is_global(self):
        result = captures("no ip source-route\n")
        self.assertEqual(result["records"][1]["rule"], "services_source_route_off")
        self.assertEqual(result["records"][1]["context_lines"], [])

    def test_recognized_repetitions_keep_distinct_source_lines(self):
        result = captures("interface GigabitEthernet0/0\n shutdown\n shutdown\n")
        self.assertEqual({n for n, value in result["records"].items()
                          if value["rule"] == "if_shutdown"}, {2, 3})

    def test_parser_does_not_report_ambiguity_for_simple_case(self):
        result = captures("interface GigabitEthernet0/0\n no shutdown\n")
        self.assertEqual(result["ambiguous_lines"], set())


if __name__ == "__main__":
    unittest.main()
