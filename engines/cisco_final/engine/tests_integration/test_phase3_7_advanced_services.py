import copy
import unittest

from dependencies.advanced_services import analyze_advanced_services


def doc(**kwargs):
    return {"contract_version": "1.0.0", **kwargs}


def results(data, complete=True):
    return analyze_advanced_services(data, partial_config=not complete)


def codes(data, complete=True):
    return [x["code"] for x in results(data, complete)["diagnostics"]]


class Phase37Tests(unittest.TestCase):
    def test_contract(self):
        with self.assertRaises(ValueError):
            results({})

    def test_no_mutation(self):
        data = doc(nat={"rules": [{"identifier": "1"}]})
        original = copy.deepcopy(data)
        results(data)
        self.assertEqual(data, original)

    def test_no_cis(self):
        self.assertFalse(results(doc())["cis_verdicts_included"])

    def test_nat_acl_resolved(self):
        data = doc(nat={"rules": [{"acl_reference": "ACL"}]}, security={"acls": [{"name": "ACL"}]})
        self.assertNotIn("ADVANCED_REFERENCE_UNRESOLVED", codes(data))

    def test_nat_acl_missing_complete(self):
        self.assertIn("ADVANCED_REFERENCE_UNRESOLVED", codes(doc(nat={"rules": [{"acl_reference": "NONE"}]})))

    def test_nat_missing_partial_is_unknown(self):
        data = doc(nat={"rules": [{"acl_reference": "NONE"}]})
        self.assertEqual("UNKNOWN", results(data, False)["references"][0]["status"])

    def test_nat_pool_limit(self):
        self.assertIn("NAT_POOL_INVENTORY_UNAVAILABLE", codes(doc(nat={"rules": [{"pool_reference": "POOL"}]})))

    def test_nat_duplicate(self):
        self.assertIn("NAT_DUPLICATE_RULE_ID", codes(doc(nat={"rules": [{"identifier": "1"}, {"identifier": "1"}]})))

    def test_nat_role_contradiction(self):
        data = doc(interfaces=[{"name": "Gi0"}], nat={"interface_roles": [
            {"interface_name": "Gi0", "role": "inside"}, {"interface_name": "Gi0", "role": "outside"}]})
        self.assertIn("NAT_CONTRADICTORY_INTERFACE_ROLE", codes(data))

    def test_dhcp_client_inventory(self):
        data = doc(interfaces=[{"name": "Gi0", "ipv4": {"assignment_method": "dhcp"}}])
        self.assertEqual(1, results(data)["inventory"]["dhcp_clients"])

    def test_dhcp_conflict(self):
        data = doc(interfaces=[{"name": "Gi0", "ipv4": {"assignment_method": "dhcp", "addresses": ["192.0.2.2/24"]}}])
        self.assertIn("DHCP_CLIENT_ADDRESS_CONTRADICTION", codes(data))

    def test_qos_acl_missing(self):
        data = doc(qos={"class_maps": [{"name": "CM", "matches": [{"kind": "acl", "value": "ACL"}]}]})
        self.assertIn("ADVANCED_REFERENCE_UNRESOLVED", codes(data))

    def test_qos_policy_resolved(self):
        data = doc(interfaces=[{"name": "Gi0"}], qos={"class_maps": [{"name": "VOICE"}],
            "policy_maps": [{"name": "OUT", "classes": [{"name": "VOICE"}]}],
            "attachments": [{"policy_name": "OUT", "interface_name": "Gi0", "direction": "egress"}]})
        self.assertNotIn("ADVANCED_REFERENCE_UNRESOLVED", codes(data))

    def test_qos_policy_class_missing(self):
        self.assertIn("ADVANCED_REFERENCE_UNRESOLVED", codes(doc(qos={"policy_maps": [
            {"name": "OUT", "classes": [{"name": "NOCLASS"}]}]})))

    def test_qos_class_default_implicit(self):
        self.assertNotIn("ADVANCED_REFERENCE_UNRESOLVED", codes(doc(qos={"policy_maps": [
            {"name": "OUT", "classes": [{"name": "class-default"}]}]})))

    def test_mpls_ldp_interface(self):
        data = doc(mpls={"ldp": {"router_id_interface": "Loopback0"}})
        self.assertIn("ADVANCED_REFERENCE_UNRESOLVED", codes(data))

    def test_mpls_protocol_not_observed(self):
        self.assertIn("MPLS_LABEL_PROTOCOL_NOT_OBSERVED", codes(doc(interfaces=[{"name": "Gi0", "mpls_enabled": True}])))

    def test_vpn_profile_and_proposal(self):
        data = doc(vpn={"crypto": {"proposals": [{"name": "P"}],
            "ipsec_profiles": [{"name": "PROF", "proposal_references": ["P"]}]},
            "tunnels": [{"identifier": "T", "technology": "ipsec", "ipsec_profile_reference": "PROF"}]})
        self.assertNotIn("ADVANCED_REFERENCE_UNRESOLVED", codes(data))

    def test_vpn_profile_missing(self):
        data = doc(vpn={"tunnels": [{"identifier": "T", "technology": "ipsec", "ipsec_profile_reference": "NO"}]})
        self.assertIn("ADVANCED_REFERENCE_UNRESOLVED", codes(data))

    def test_vpn_endpoint_family(self):
        data = doc(vpn={"tunnels": [{"identifier": "T", "technology": "gre",
            "local_endpoint": "192.0.2.1", "remote_endpoint": "2001:db8::1"}]})
        self.assertIn("VPN_ENDPOINT_FAMILY_MISMATCH", codes(data))

    def test_vpn_duplicate(self):
        self.assertIn("VPN_DUPLICATE_TUNNEL", codes(doc(vpn={"tunnels": [
            {"identifier": "T"}, {"identifier": "T"}]})))

    def test_pki_duplicate_trustpoint(self):
        self.assertIn("PKI_DUPLICATE_TRUSTPOINT", codes(doc(pki={"trustpoints": [
            {"name": "CA"}, {"name": "CA"}]})))

    def test_pki_keypair_not_inventory(self):
        self.assertIn("PKI_KEYPAIR_INVENTORY_UNAVAILABLE", codes(doc(pki={"trustpoints": [
            {"name": "CA", "keypair_reference": "K"}]})))

    def test_pki_duplicate_certificate(self):
        self.assertIn("PKI_DUPLICATE_CERTIFICATE_ID", codes(doc(pki={"certificate_chains": [
            {"name": "CA", "certificates": [{"identifier": "AA"}, {"identifier": "AA"}]}]})))

    def test_multicast_bsr_interface(self):
        self.assertIn("ADVANCED_REFERENCE_UNRESOLVED", codes(doc(multicast={"bsr_candidates": [
            {"source_interface": "Loopback99", "hash_mask_length": 30}]})))

    def test_multicast_msdp_interface(self):
        data = doc(multicast={"msdp": {"peers": [{"address": "192.0.2.1", "connect_source_interface": "Lo0"}]}})
        self.assertIn("ADVANCED_REFERENCE_UNRESOLVED", codes(data))

    def test_multicast_global_disabled(self):
        data = doc(multicast={"routing_enabled": False, "rendezvous_points": ["192.0.2.10"]})
        self.assertIn("MULTICAST_RP_GLOBAL_DISABLED", codes(data))

    def test_multicast_interface_shutdown(self):
        data = doc(interfaces=[{"name": "Gi0", "admin_enabled": False, "pim_mode": "sparse-mode"}])
        self.assertIn("MULTICAST_PIM_INTERFACE_SHUTDOWN", codes(data))


if __name__ == "__main__":
    unittest.main()
