import copy
import json
from pathlib import Path
import unittest

from dependencies.routing_auth import analyze_routing_extended

ROOT = Path(__file__).resolve().parents[1]


def doc(routing=None, interfaces=None, vrfs=None, maps=None):
    return {"contract_version": "1.0.0", "routing": routing or {},
            "interfaces": interfaces or [], "network_instances": vrfs or [],
            "routing_policies": {"route_maps": maps or []}}


def analyze(d, complete=False):
    return analyze_routing_extended(d, partial_config=not complete)


def codes(d, complete=False):
    return [x["code"] for x in analyze(d, complete)["diagnostics"]]


class RoutingAuthTests(unittest.TestCase):
    def test_no_mutation(self):
        d = doc({"ospf": [{"identifier": "1", "version": 2, "areas": [{"area_id": "0",
            "authentication": {"method": "key_chain", "key_chain_reference": "K"}}]}]})
        original = copy.deepcopy(d)
        analyze(d)
        self.assertEqual(d, original)

    def test_no_cis(self):
        self.assertFalse(analyze(doc())["cis_verdicts_included"])

    def test_ospf_area_chain_resolved(self):
        d = doc({"key_chains": [{"name": "K"}], "ospf": [{"identifier": "1", "version": 2,
            "areas": [{"area_id": "0", "authentication": {"method": "key_chain", "key_chain_reference": "K"}}]}]})
        self.assertNotIn("KEY_CHAIN_UNRESOLVED", codes(d))

    def test_ospf_area_chain_missing(self):
        d = doc({"ospf": [{"identifier": "1", "version": 2, "areas": [
            {"area_id": "0", "authentication": {"method": "key_chain", "key_chain_reference": "K"}}]}]})
        self.assertIn("KEY_CHAIN_UNRESOLVED", codes(d, True))

    def test_ospfv3_interface_auth(self):
        d = doc({"ospf": [{"identifier": "2", "version": 3, "interface_settings": [
            {"interface": "Gi0", "authentication": {"method": "ipsec", "secret_configured": True}}]}]},
            interfaces=[{"name": "Gi0"}])
        self.assertEqual(analyze(d)["routing_authentication"][0]["protocol"], "ospfv3")

    def test_ospf_virtual_link(self):
        d = doc({"ospf": [{"identifier": "1", "version": 2, "virtual_links": [
            {"peer_router_id": "192.0.2.1", "authentication": {"method": "plaintext", "secret_configured": False}}]}]})
        self.assertIn("AUTH_SECRET_NOT_CONFIGURED", codes(d))

    def test_removed_ospf_chain_not_missing(self):
        d = doc({"ospf": [{"identifier": "1", "version": 2, "areas": [{"area_id": "0",
            "authentication": {"method": "key_chain", "key_chain_reference": "OLD", "key_chain_setting": "removed"}}]}]})
        self.assertNotIn("KEY_CHAIN_UNRESOLVED", codes(d, True))

    def test_eigrp_classic_chain(self):
        d = doc({"key_chains": [{"name": "KEY"}], "eigrp_interfaces": [
            {"interface": "Gi0", "authentication": {"method": "md5", "key_chain_reference": "KEY"}}]})
        self.assertNotIn("KEY_CHAIN_UNRESOLVED", codes(d))

    def test_eigrp_named_chain_missing(self):
        d = doc({"eigrp": [{"mode": "named", "name": "FABRIC", "address_families": [
            {"afi": "ipv4", "autonomous_system": 100, "interface_settings": [
                {"interface": "Gi0", "authentication": {"method": "md5", "key_chain_reference": "MISSING"}}]}]}]})
        self.assertIn("KEY_CHAIN_UNRESOLVED", codes(d, True))

    def test_eigrp_removed_chain_not_missing(self):
        d = doc({"eigrp_interfaces": [{"interface": "Gi0", "authentication":
            {"key_chain_reference": "OLD", "key_chain_setting": "removed"}}]})
        self.assertNotIn("KEY_CHAIN_UNRESOLVED", codes(d, True))

    def test_bgp_peer_group_auth(self):
        d = doc({"key_chains": [{"name": "KEY"}], "bgp": [{"local_as": 65000,
            "peer_groups": [{"name": "PEERS", "authentication": {"method": "tcp_ao", "key_reference": "KEY"}}]}]})
        self.assertNotIn("KEY_CHAIN_UNRESOLVED", codes(d))

    def test_bgp_neighbor_auth_missing(self):
        d = doc({"bgp": [{"local_as": 65000, "neighbors": [
            {"peer": "192.0.2.1", "remote_as": 65001,
             "authentication": {"method": "tcp_ao", "key_reference": "UNKNOWN"}}]}]})
        self.assertIn("KEY_CHAIN_UNRESOLVED", codes(d, True))

    def test_bgp_af_peer_auth(self):
        d = doc({"bgp": [{"local_as": 65000, "address_families": [{"afi": "ipv4", "peers": [
            {"peer": "192.0.2.1", "remote_as": 65001,
             "authentication": {"method": "tcp_md5", "secret_configured": True}}]}]}]})
        self.assertIn("bgp", [x["protocol"] for x in analyze(d)["routing_authentication"]])

    def test_bgp_password_not_observed(self):
        d = doc({"bgp": [{"local_as": 65000, "neighbors": [
            {"peer": "192.0.2.1", "remote_as": 65001, "authentication": {"method": "tcp_md5"}}]}]})
        self.assertIn("AUTH_MATERIAL_NOT_OBSERVED", codes(d))

    def test_ospf_redist_bgp_resolved(self):
        d = doc({"bgp": [{"local_as": 65000}], "ospf": [{"identifier": "1", "version": 2,
            "redistributions": [{"protocol": "bgp", "process": "65000"}]}]})
        self.assertNotIn("REDISTRIBUTION_SOURCE_UNRESOLVED", codes(d))

    def test_ospf_redist_bgp_missing(self):
        d = doc({"ospf": [{"identifier": "1", "version": 2,
            "redistributions": [{"protocol": "bgp", "process": "65001"}]}]})
        self.assertIn("REDISTRIBUTION_SOURCE_UNRESOLVED", codes(d, True))

    def test_redist_ospfv3_matches_version(self):
        d = doc({"ospf": [{"identifier": "3", "version": 3}], "bgp": [{"local_as": 65000,
            "redistributions": [{"protocol": "ospfv3", "process": "3"}]}]})
        self.assertNotIn("REDISTRIBUTION_SOURCE_UNRESOLVED", codes(d))

    def test_redist_ospfv3_wrong_version(self):
        d = doc({"ospf": [{"identifier": "3", "version": 2}], "bgp": [{"local_as": 65000,
            "redistributions": [{"protocol": "ospfv3", "process": "3"}]}]})
        self.assertIn("REDISTRIBUTION_SOURCE_UNRESOLVED", codes(d, True))

    def test_redist_route_map(self):
        d = doc({"ospf": [{"identifier": "1", "version": 2,
            "redistributions": [{"protocol": "connected", "route_map": "GOOD"}]}]},
            maps=[{"name": "GOOD"}])
        self.assertNotIn("ROUTE_MAP_UNRESOLVED", codes(d))

    def test_redist_route_map_missing(self):
        d = doc({"ospf": [{"identifier": "1", "version": 2,
            "redistributions": [{"protocol": "connected", "route_map": "BAD"}]}]})
        self.assertIn("ROUTE_MAP_UNRESOLVED", codes(d, True))

    def test_redist_vrf_missing(self):
        d = doc({"ospf": [{"identifier": "1", "version": 2,
            "redistributions": [{"protocol": "static", "network_instance": "BLUE"}]}]})
        self.assertIn("VRF_UNRESOLVED", codes(d, True))

    def test_redist_static_no_process(self):
        d = doc({"ospf": [{"identifier": "1", "version": 2,
            "redistributions": [{"protocol": "static"}]}]})
        self.assertNotIn("REDISTRIBUTION_PROCESS_UNSPECIFIED", codes(d))

    def test_partial_complete_distinction(self):
        d = doc({"ospf": [{"identifier": "1", "version": 2, "areas": [{"area_id": "0",
            "authentication": {"key_chain_reference": "UNKNOWN"}}]}]})
        a = analyze(d)["routing_authentication"][0]["key_chain"]["status"]
        b = analyze(d, True)["routing_authentication"][0]["key_chain"]["status"]
        self.assertEqual((a, b), ("UNKNOWN", "MISSING"))

    def test_ios15_fixture(self):
        d = json.loads((ROOT / "Test/01_IOS15_EDGE_MULTIPROTOCOL_adapte.json").read_text())
        self.assertEqual(analyze(d)["schema_version"], "6nlg.dependency.routing_extended.v1")

    def test_iosxe_fixture(self):
        d = json.loads((ROOT / "Test/02_IOSXE17_PE_L3VPN_QOS_adapte.json").read_text())
        self.assertIn("redistribution_dependencies", analyze(d))


if __name__ == "__main__":
    unittest.main()
