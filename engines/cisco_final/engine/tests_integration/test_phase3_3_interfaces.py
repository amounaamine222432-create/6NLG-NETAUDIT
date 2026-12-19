"""Phase 3.3 regression and dependency edge cases."""
import copy
import json
from pathlib import Path
import unittest

from dependencies.interfaces import analyze_interfaces


ROOT = Path(__file__).resolve().parents[1]


def base(*interfaces, vrfs=None, lags=None):
    return {"contract_version": "1.0.0", "interfaces": list(interfaces),
            "network_instances": vrfs, "interface_aggregations": lags}


def iface(name, **kw):
    return {"name": name, "kind": kw.pop("kind", "physical"), **kw}


def codes(doc, **kwargs):
    return [d["code"] for d in analyze_interfaces(doc, **kwargs)["diagnostics"]]


class InterfaceDependenciesTests(unittest.TestCase):
    def test_contract_rejected(self):
        with self.assertRaises(ValueError):
            analyze_interfaces({"contract_version": "2"})

    def test_does_not_mutate_ir(self):
        doc = base(iface("Gi0/0", ipv4={"addresses": [{"address": "10.0.0.1", "prefix_length": 24}]}))
        original = copy.deepcopy(doc)
        analyze_interfaces(doc)
        self.assertEqual(doc, original)

    def test_vrf_reference_resolved(self):
        doc = base(iface("Gi0/0", vrf="BLUE"), vrfs=[{"name": "BLUE", "kind": "L3VRF"}])
        self.assertEqual(analyze_interfaces(doc)["interfaces"][0]["vrf"]["status"], "RESOLVED")

    def test_vrf_unknown_for_partial(self):
        self.assertIn("VRF_UNRESOLVED", codes(base(iface("Gi0/0", vrf="BLUE"))))

    def test_vrf_missing_for_complete(self):
        doc = base(iface("Gi0/0", vrf="BLUE"))
        self.assertEqual(analyze_interfaces(doc, partial_config=False)["interfaces"][0]["vrf"]["status"], "MISSING")

    def test_parent_derived_for_subinterface(self):
        doc = base(iface("Gi0/0"), iface("Gi0/0.100", kind="subinterface"))
        self.assertEqual(analyze_interfaces(doc)["interfaces"][1]["parent"]["status"], "RESOLVED")

    def test_missing_parent(self):
        self.assertIn("PARENT_UNRESOLVED", codes(base(iface("Gi0/0.100", kind="subinterface"))))

    def test_subinterface_encapsulation_unobserved(self):
        self.assertIn("SUBINTERFACE_ENCAPSULATION_NOT_OBSERVED", codes(base(iface("Gi0/0.10", kind="subinterface"))))

    def test_tagged_vlan_reference_is_not_falsely_resolved(self):
        doc = base(iface("Gi0/0.10", kind="subinterface", encapsulation={"kind": "dot1q", "outer_vlan": 10}))
        self.assertEqual(analyze_interfaces(doc)["interfaces"][0]["encapsulation"]["declaration_status"], "NOT_REPRESENTED_IN_IR")

    def test_invalid_qinq_outer(self):
        doc = base(iface("Gi0/0.10", encapsulation={"kind": "qinq", "inner_vlan": 10}))
        self.assertIn("TAGGED_ENCAPSULATION_MISSING_OUTER_VLAN", codes(doc))

    def test_invalid_qinq_inner(self):
        doc = base(iface("Gi0/0.10", encapsulation={"kind": "qinq", "outer_vlan": 10}))
        self.assertIn("QINQ_MISSING_INNER_VLAN", codes(doc))

    def test_lag_resolved(self):
        doc = base(iface("Gi0/0", lag="Po1"), lags=[{"name": "Po1", "members": ["Gi0/0"]}])
        self.assertNotIn("LAG_UNRESOLVED", codes(doc))

    def test_lag_member_missing(self):
        doc = base(lags=[{"name": "Po1", "members": ["Gi9/9"]}])
        self.assertIn("LAG_MEMBER_UNRESOLVED", codes(doc, partial_config=False))

    def test_unnumbered_resolved(self):
        doc = base(iface("Lo0"), iface("Gi0/0", ipv4={"assignment_method": "unnumbered", "unnumbered_interface": "Lo0"}))
        self.assertEqual(analyze_interfaces(doc)["interfaces"][1]["unnumbered_source"]["status"], "RESOLVED")

    def test_unnumbered_self(self):
        doc = base(iface("Gi0/0", ipv4={"unnumbered_interface": "Gi0/0"}))
        self.assertIn("UNNUMBERED_SELF_REFERENCE", codes(doc))

    def test_unnumbered_missing_reference(self):
        doc = base(iface("Gi0/0", ipv4={"assignment_method": "unnumbered"}))
        self.assertIn("UNNUMBERED_SOURCE_NOT_SPECIFIED", codes(doc))

    def test_ipv4_and_ipv6(self):
        doc = base(iface("Gi0/0", ipv4={"addresses": [{"address": "192.0.2.1", "prefix_length": 24, "secondary": False}]},
                         ipv6={"enabled": True, "addresses": [{"address": "2001:db8::1", "prefix_length": 64}]}))
        row = analyze_interfaces(doc)["interfaces"][0]
        self.assertEqual(row["addresses"]["ipv4"][0]["network"], "192.0.2.0/24")
        self.assertEqual(row["addresses"]["ipv6"][0]["network"], "2001:db8::/64")

    def test_invalid_ip(self):
        doc = base(iface("Gi0/0", ipv4={"addresses": [{"address": "not-ip", "prefix_length": 24}]}))
        self.assertIn("INVALID_IP_ADDRESS", codes(doc))

    def test_overlapping_ipv4_same_vrf(self):
        a = iface("Gi0/0", ipv4={"addresses": [{"address": "10.0.0.1", "prefix_length": 24}]})
        b = iface("Gi0/1", ipv4={"addresses": [{"address": "10.0.0.99", "prefix_length": 25}]})
        self.assertIn("OVERLAPPING_IP_PREFIX", codes(base(a, b)))

    def test_same_prefix_different_vrf_not_overlap(self):
        addr = {"addresses": [{"address": "10.0.0.1", "prefix_length": 24}]}
        doc = base(iface("Gi0/0", vrf="A", ipv4=addr), iface("Gi0/1", vrf="B", ipv4=addr))
        self.assertNotIn("OVERLAPPING_IP_PREFIX", codes(doc))

    def test_same_interface_secondary_not_overlap(self):
        doc = base(iface("Gi0/0", ipv4={"addresses": [
            {"address": "10.0.0.1", "prefix_length": 24}, {"address": "10.0.0.2", "prefix_length": 24, "secondary": True}]}))
        self.assertNotIn("OVERLAPPING_IP_PREFIX", codes(doc))

    def test_real_ios15_fixture(self):
        doc = json.loads((ROOT / "Test/01_IOS15_EDGE_MULTIPROTOCOL_adapte.json").read_text())
        self.assertGreater(len(analyze_interfaces(doc)["interfaces"]), 0)

    def test_real_iosxe17_fixture(self):
        doc = json.loads((ROOT / "Test/02_IOSXE17_PE_L3VPN_QOS_adapte.json").read_text())
        result = analyze_interfaces(doc)
        self.assertIn("CUSTOMER_A", result["network_instances"])
        self.assertFalse(result["cis_verdicts_included"])


if __name__ == "__main__":
    unittest.main()
