import unittest

from dependencies.global_validation import analyze_global
from dependencies.management import analyze_management
from dependencies.source_ios15 import analyze_ios15_source


def doc(**overrides):
    return {"contract_version": "1.0.0", **overrides}


def codes(source, document=None):
    return [d["code"] for d in analyze_ios15_source(source, document or doc())["diagnostics"]]


class IOS15CorrectionsTests(unittest.TestCase):
    def test_vty_missing_acl_diagnostic(self):
        data = doc(system={"management": {"lines": [{"name": "vty 0 4", "access_list": "NOT_DEFINED"}]}},
                   security={"acls": []})
        result = analyze_management(data, partial_config=False)
        alerts = [d for d in result["diagnostics"] if d["code"] == "VTY_ACL_UNRESOLVED"]
        self.assertEqual(1, len(alerts))
        self.assertEqual([0, 1, 2, 3, 4], alerts[0]["vty_lines"])
        self.assertEqual("MISSING", alerts[0]["reference"]["status"])

    def test_vty_resolved_acl(self):
        data = doc(system={"management": {"lines": [{"name": "vty 0 4", "access_list": "A"}]}},
                   security={"acls": [{"name": "A"}]})
        self.assertNotIn("VTY_ACL_UNRESOLVED", [x["code"] for x in analyze_management(data)["diagnostics"]])

    def test_vty_partial_unknown(self):
        data = doc(system={"management": {"lines": [{"name": "vty 0 4", "access_list": "X"}]}})
        alerts = [x for x in analyze_management(data)["diagnostics"] if x["code"] == "VTY_ACL_UNRESOLVED"]
        self.assertEqual("UNKNOWN", alerts[0]["reference"]["status"])

    def test_ospf_source_implicit(self):
        self.assertIn("OSPF_PROCESS_NOT_EXPLICITLY_DECLARED", codes("interface Loopback0\n ip ospf 999 area 0\n!\nrouter ospf 1\n!\n"))

    def test_ospf_declared_no_alert(self):
        self.assertNotIn("OSPF_PROCESS_NOT_EXPLICITLY_DECLARED", codes("interface Loopback0\n ip ospf 1 area 0\n!\nrouter ospf 1\n!\n"))

    def test_nat_acl_source_unresolved(self):
        source = "ip nat inside source list A interface GigabitEthernet0/0 overload\n"
        self.assertIn("NAT_SOURCE_ACL_UNRESOLVED", codes(source))
        self.assertIn("NAT_SOURCE_RULE_NOT_REPRESENTED_IN_IR", codes(source))

    def test_nat_acl_source_resolved(self):
        data = doc(security={"acls": [{"name": "A"}]})
        self.assertNotIn("NAT_SOURCE_ACL_UNRESOLVED", codes("ip nat inside source list A interface Gi0 overload\n", data))

    def test_nat_pool_inventory_unknown(self):
        self.assertIn("NAT_SOURCE_POOL_INVENTORY_UNAVAILABLE", codes("ip nat inside source list A pool P overload\n"))

    def test_duplicate_acl_sequence_source(self):
        source = "ip access-list extended A\n 10 permit ip any any\n 10 deny ip any any\n!\n"
        self.assertIn("ACL_SOURCE_SEQUENCE_REDECLARED", codes(source))

    def test_duplicate_prefix_sequence_source(self):
        source = "ip prefix-list P seq 5 permit 10.0.0.0/8\nip prefix-list P seq 5 deny 11.0.0.0/8\n"
        self.assertIn("PREFIX_SOURCE_SEQUENCE_REDECLARED", codes(source))

    def test_duplicate_route_map_sequence_source(self):
        source = "route-map R permit 10\n set metric 20\n!\nroute-map R deny 10\n"
        self.assertIn("ROUTE_MAP_SOURCE_SEQUENCE_REDECLARED", codes(source))

    def test_single_references_no_source_duplicates(self):
        source = "ip access-list extended A\n 10 permit ip any any\n!\nroute-map R permit 10\n set metric 20\n!\n"
        self.assertNotIn("ACL_SOURCE_SEQUENCE_REDECLARED", codes(source))
        self.assertNotIn("ROUTE_MAP_SOURCE_SEQUENCE_REDECLARED", codes(source))

    def test_global_source_provenance(self):
        result = analyze_global(doc(), source_text="ip nat inside source list MISSING interface Gi0 overload\n")
        self.assertTrue(any(x["phase"] == "source_ios15" for x in result["diagnostics"]))
        self.assertEqual(7, result["summary"]["analyzers"])

    def test_global_no_source_stays_six(self):
        self.assertEqual(6, analyze_global(doc())["summary"]["analyzers"])


if __name__ == "__main__":
    unittest.main()
