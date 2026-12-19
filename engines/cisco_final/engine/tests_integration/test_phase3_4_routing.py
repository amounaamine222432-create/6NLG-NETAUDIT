import copy
import json
from pathlib import Path
import unittest

from dependencies.routing import analyze_routing

ROOT = Path(__file__).resolve().parents[1]


def doc(routing=None, policies=None, interfaces=None, vrfs=None, security=None):
    return {"contract_version": "1.0.0", "routing": routing or {},
            "routing_policies": policies or {}, "interfaces": interfaces or [],
            "network_instances": vrfs or [], "security": security or {}}


def report(d, complete=False):
    return analyze_routing(d, partial_config=not complete)


def codes(d, complete=False):
    return [x["code"] for x in report(d, complete)["diagnostics"]]


class RoutingDependencyTests(unittest.TestCase):
    def test_version_rejected(self):
        with self.assertRaises(ValueError):
            report({"contract_version": "0.9"})

    def test_no_mutation(self):
        d = doc({"ospf": [{"identifier": "1", "version": 2}]})
        old = copy.deepcopy(d)
        report(d)
        self.assertEqual(d, old)

    def test_no_cis_verdict(self):
        self.assertFalse(report(doc())["cis_verdicts_included"])

    def test_ospf_area_resolution(self):
        d = doc({"ospf": [{"identifier": "1", "version": 2,
                           "areas": [{"area_id": "0"}], "network_statements": [{"area": "0"}]}]})
        self.assertNotIn("OSPF_AREA_UNRESOLVED", codes(d))

    def test_ospf_area_missing(self):
        d = doc({"ospf": [{"identifier": "1", "version": 2,
                           "network_statements": [{"area": "99"}]}]})
        self.assertIn("OSPF_AREA_UNRESOLVED", codes(d, True))

    def test_ospf_interface_missing(self):
        d = doc({"ospf": [{"identifier": "1", "version": 2, "interface_settings": [{"interface": "Gi9"}]}]})
        self.assertIn("ROUTING_INTERFACE_UNRESOLVED", codes(d, True))

    def test_ospf_passive_contradiction(self):
        d = doc({"ospf": [{"identifier": "1", "version": 2,
                           "passive_interfaces": ["Gi1"], "non_passive_interfaces": ["Gi1"]}]},
                interfaces=[{"name": "Gi1"}])
        self.assertIn("OSPF_PASSIVE_CONTRADICTION", codes(d))

    def test_ospf_vrf_missing(self):
        d = doc({"ospf": [{"identifier": "1", "version": 2, "network_instance": "BLUE"}]})
        self.assertIn("VRF_UNRESOLVED", codes(d, True))

    def test_ospf_duplicate_process(self):
        p = {"identifier": "1", "version": 2}
        self.assertIn("DUPLICATE_OSPF_PROCESS", codes(doc({"ospf": [p, p]})))

    def test_ospf_interface_binding_missing_process(self):
        d = doc(interfaces=[{"name": "Gi0", "ospf_bindings": [{"process": "9", "version": 2, "area": "0"}]}])
        self.assertIn("OSPF_PROCESS_UNRESOLVED", codes(d, True))

    def test_eigrp_classic_interface(self):
        d = doc({"eigrp": [{"mode": "classic", "autonomous_system": 100, "afi": "ipv4",
                             "interface_settings": [{"interface": "Gi0"}]}]}, interfaces=[{"name": "Gi0"}])
        self.assertNotIn("ROUTING_INTERFACE_UNRESOLVED", codes(d))

    def test_eigrp_named_af_vrf(self):
        d = doc({"eigrp": [{"mode": "named", "name": "FABRIC", "address_families": [
            {"afi": "ipv4", "autonomous_system": 100, "network_instance": "BLUE"}]}]})
        self.assertIn("VRF_UNRESOLVED", codes(d, True))

    def test_eigrp_duplicate_af(self):
        af = {"afi": "ipv4", "autonomous_system": 100}
        d = doc({"eigrp": [{"mode": "named", "name": "FABRIC", "address_families": [af, af]}]})
        self.assertIn("DUPLICATE_EIGRP_AF", codes(d))

    def test_eigrp_classic_as_reference(self):
        d = doc({"eigrp_interfaces": [{"interface": "Gi0", "autonomous_system": 100}]},
                interfaces=[{"name": "Gi0"}])
        self.assertIn("EIGRP_AS_UNRESOLVED", codes(d, True))

    def test_bgp_peer_group(self):
        d = doc({"bgp": [{"local_as": 65000, "peer_groups": [{"name": "WAN"}],
                          "neighbors": [{"peer": "192.0.2.1", "inherited_group": "WAN"}]}]})
        self.assertNotIn("BGP_PEER_GROUP_UNRESOLVED", codes(d))

    def test_bgp_missing_group(self):
        d = doc({"bgp": [{"local_as": 65000, "neighbors": [{"peer": "192.0.2.1", "inherited_group": "WAN"}]}]})
        self.assertIn("BGP_PEER_GROUP_UNRESOLVED", codes(d, True))

    def test_bgp_missing_remote_as(self):
        d = doc({"bgp": [{"local_as": 65000, "neighbors": [{"peer": "192.0.2.1"}]}]})
        self.assertIn("BGP_REMOTE_AS_NOT_OBSERVED", codes(d))

    def test_bgp_route_map_resolved(self):
        d = doc({"bgp": [{"local_as": 65000, "neighbors": [{"peer": "192.0.2.1", "remote_as": 65001,
                          "import_policies": ["FILTER"]}]}]}, policies={"route_maps": [{"name": "FILTER"}]})
        self.assertNotIn("ROUTE_MAP_UNRESOLVED", codes(d))

    def test_bgp_route_map_missing(self):
        d = doc({"bgp": [{"local_as": 65000, "address_families": [{"afi": "ipv4", "peers": [
            {"peer": "192.0.2.1", "remote_as": 65001, "export_policies": ["NOPE"]}]}]}]})
        self.assertIn("ROUTE_MAP_UNRESOLVED", codes(d, True))

    def test_bgp_update_source_literal_ip(self):
        d = doc({"bgp": [{"local_as": 65000, "neighbors": [
            {"peer": "192.0.2.1", "remote_as": 65001, "update_source": "10.0.0.1"}]}]})
        self.assertNotIn("BGP_UPDATE_SOURCE_UNRESOLVED", codes(d, True))

    def test_bgp_update_source_interface_missing(self):
        d = doc({"bgp": [{"local_as": 65000, "neighbors": [
            {"peer": "192.0.2.1", "remote_as": 65001, "update_source": "Loopback9"}]}]})
        self.assertIn("BGP_UPDATE_SOURCE_UNRESOLVED", codes(d, True))

    def test_bgp_duplicate_neighbor(self):
        peer = {"peer": "192.0.2.1", "remote_as": 65001}
        d = doc({"bgp": [{"local_as": 65000, "neighbors": [peer, peer]}]})
        self.assertIn("DUPLICATE_BGP_NEIGHBOR", codes(d))

    def test_static_route_interface_and_vrf(self):
        d = doc({"static_routes": [{"destination": "10.0.0.0/24", "next_hop": "192.0.2.1",
                                     "outgoing_interface": "Gi0", "network_instance": "BLUE"}]},
                interfaces=[{"name": "Gi0"}], vrfs=[{"name": "BLUE"}])
        self.assertNotIn("VRF_UNRESOLVED", codes(d))
        self.assertNotIn("ROUTING_INTERFACE_UNRESOLVED", codes(d))

    def test_static_interface_next_hop_reference(self):
        d = doc({"static_routes": [{"destination": "10.0.0.0/24", "next_hop": {"interface": "Gi0"}}]})
        self.assertIn("ROUTING_INTERFACE_UNRESOLVED", codes(d, True))

    def test_static_family_mismatch(self):
        d = doc({"static_routes": [{"destination": "10.0.0.0/24", "next_hop": "2001:db8::1"}]})
        self.assertIn("STATIC_NEXTHOP_FAMILY_MISMATCH", codes(d))

    def test_static_missing_nexthop(self):
        d = doc({"static_routes": [{"destination": "10.0.0.0/24"}]})
        self.assertIn("STATIC_NEXTHOP_MISSING", codes(d))

    def test_policy_prefix_list_missing(self):
        d = doc(policies={"route_maps": [{"name": "FILTER", "statements": [{"identifier": "10",
            "matches": [{"kind": "prefix_set_ipv4", "name": "PL-NOT-DEFINED"}]}]}]})
        self.assertIn("POLICY_MATCH_UNRESOLVED", codes(d, True))

    def test_policy_prefix_list_resolved(self):
        d = doc(policies={"route_maps": [{"name": "FILTER", "statements": [{"identifier": "10",
            "matches": [{"kind": "prefix_set_ipv4", "name": "PL"}]}]}], "prefix_lists": [{"name": "PL"}]})
        self.assertNotIn("POLICY_MATCH_UNRESOLVED", codes(d))

    def test_policy_duplicate_statement(self):
        d = doc(policies={"route_maps": [{"name": "FILTER", "statements": [{"identifier": "10"}, {"identifier": "10"}]}]})
        self.assertIn("DUPLICATE_ROUTE_MAP_STATEMENT", codes(d))

    def test_partial_vs_complete(self):
        d = doc({"ospf": [{"identifier": "1", "version": 2, "network_instance": "BLUE"}]})
        partial = report(d)["ospf"][0]["vrf"]["status"]
        complete = report(d, True)["ospf"][0]["vrf"]["status"]
        self.assertEqual((partial, complete), ("UNKNOWN", "MISSING"))

    def test_ios15_fixture(self):
        d = json.loads((ROOT / "Test/01_IOS15_EDGE_MULTIPROTOCOL_adapte.json").read_text())
        self.assertEqual(report(d)["schema_version"], "6nlg.dependency.routing.v1")

    def test_iosxe_fixture(self):
        d = json.loads((ROOT / "Test/02_IOSXE17_PE_L3VPN_QOS_adapte.json").read_text())
        self.assertGreater(len(report(d)["bgp"]), 0)


if __name__ == "__main__":
    unittest.main()
