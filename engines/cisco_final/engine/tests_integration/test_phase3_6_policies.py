import copy
import unittest

from dependencies.policies import analyze_policies


def document(acls=None, prefixes=None, maps=None, **other):
    return {"contract_version": "1.0.0", "security": {"acls": acls or []},
            "routing_policies": {"prefix_lists": prefixes or [], "route_maps": maps or []}, **other}


def codes(doc, complete=True):
    return [x["code"] for x in analyze_policies(doc, partial_config=not complete)["diagnostics"]]


class Phase36PoliciesTests(unittest.TestCase):
    def test_no_mutation(self):
        data = document(acls=[{"name": "A", "family": "ipv4", "entries": []}])
        prior = copy.deepcopy(data)
        analyze_policies(data)
        self.assertEqual(data, prior)

    def test_contract_guard(self):
        with self.assertRaises(ValueError):
            analyze_policies({"contract_version": "2.0.0"})

    def test_no_cis_verdict(self):
        self.assertFalse(analyze_policies(document())["cis_verdicts_included"])

    def test_standard_acl(self):
        self.assertEqual([], codes(document(acls=[{"name": "STANDARD", "family": "ipv4", "entries": [
            {"sequence": 10, "action": "permit", "source": {"kind": "host", "address": "192.0.2.10"}}]}])))

    def test_extended_acl(self):
        self.assertEqual([], codes(document(acls=[{"name": "EXT", "family": "ipv4", "entries": [
            {"sequence": 10, "action": "permit", "protocol": "tcp", "destination_port": {"operator": "eq", "start": 443}}]}])))

    def test_ipv6_acl(self):
        self.assertEqual([], codes(document(acls=[{"name": "IPV6", "family": "ipv6", "entries": [
            {"sequence": 10, "action": "permit", "source": {"kind": "any", "address_family": "ipv6"}}]}])))

    def test_acl_family_conflict(self):
        self.assertIn("ACL_ADDRESS_FAMILY_MISMATCH", codes(document(acls=[{"name": "A", "family": "ipv6", "entries": [
            {"action": "permit", "source": {"kind": "any", "address_family": "ipv4"}}]}])))

    def test_acl_port_protocol_conflict(self):
        self.assertIn("ACL_PORT_PROTOCOL_MISMATCH", codes(document(acls=[{"name": "A", "family": "ipv4", "entries": [
            {"action": "permit", "protocol": "icmp", "destination_port": {"operator": "eq", "start": 80}}]}])))

    def test_acl_duplicate_sequence(self):
        self.assertIn("DUPLICATE_ACL_SEQUENCE", codes(document(acls=[{"name": "A", "family": "ipv4", "entries": [
            {"sequence": 10, "action": "permit"}, {"sequence": 10, "action": "deny"}]}])))

    def test_duplicate_acl_name(self):
        self.assertIn("DUPLICATE_ACL_NAME", codes(document(acls=[{"name": "A"}, {"name": "A"}])))

    def test_acl_object_group_limit(self):
        self.assertIn("ACL_OBJECT_GROUP_NOT_IN_CONTRACT", codes(document(acls=[{"name": "A", "entries": [
            {"source": {"kind": "object_group", "name": "WEB"}}]}])))

    def test_prefix_ipv4(self):
        self.assertEqual([], codes(document(prefixes=[{"name": "P", "family": "ipv4", "entries": [
            {"sequence": 10, "action": "permit", "prefix": "10.0.0.0/8", "ge": 16, "le": 24}]}])))

    def test_prefix_ipv6(self):
        self.assertEqual([], codes(document(prefixes=[{"name": "P6", "family": "ipv6", "entries": [
            {"sequence": 10, "action": "permit", "prefix": "2001:db8::/32"}]}])))

    def test_prefix_duplicate_sequence(self):
        self.assertIn("DUPLICATE_PREFIX_SEQUENCE", codes(document(prefixes=[{"name": "P", "family": "ipv4", "entries": [
            {"sequence": 5, "prefix": "10.0.0.0/8"}, {"sequence": 5, "prefix": "172.16.0.0/12"}]}])))

    def test_prefix_invalid_length(self):
        self.assertIn("PREFIX_LENGTH_INVALID", codes(document(prefixes=[{"name": "P", "family": "ipv4", "entries": [
            {"prefix": "10.0.0.0/8", "ge": 25, "le": 24}]}])))

    def test_prefix_family_mismatch(self):
        self.assertIn("PREFIX_FAMILY_MISMATCH", codes(document(prefixes=[{"name": "P", "family": "ipv4", "entries": [
            {"prefix": "2001:db8::/32"}]}])))

    def test_duplicate_prefix_name_family(self):
        self.assertIn("DUPLICATE_PREFIX_LIST_NAME_FAMILY", codes(document(prefixes=[
            {"name": "P", "family": "ipv4"}, {"name": "P", "family": "ipv4"}])))

    def test_route_map_acl_match(self):
        data = document(acls=[{"name": "ACL", "family": "ipv4", "entries": []}], maps=[{"name": "RM", "statements": [
            {"identifier": "10", "decision": "accept", "actions": [], "matches": [{"kind": "acl", "name": "ACL"}]}]}])
        self.assertEqual("RESOLVED", analyze_policies(data)["references"][0]["status"])

    def test_route_map_prefix_ipv6_match(self):
        data = document(prefixes=[{"name": "V6", "family": "ipv6", "entries": []}], maps=[{"name": "RM", "statements": [
            {"identifier": "10", "decision": "accept", "actions": [], "matches": [{"kind": "prefix_set_ipv6", "name": "V6"}]}]}])
        self.assertNotIn("POLICY_REFERENCE_UNRESOLVED", codes(data))

    def test_route_map_prefix_family_mismatch(self):
        data = document(prefixes=[{"name": "V4", "family": "ipv4", "entries": []}], maps=[{"name": "RM", "statements": [
            {"identifier": "10", "decision": "accept", "actions": [], "matches": [{"kind": "prefix_set_ipv6", "name": "V4"}]}]}])
        self.assertIn("POLICY_FAMILY_MISMATCH", codes(data))

    def test_route_map_missing_acl_complete(self):
        data = document(maps=[{"name": "RM", "statements": [
            {"identifier": "10", "decision": "accept", "actions": [], "matches": [{"kind": "acl", "name": "GONE"}]}]}])
        self.assertEqual("MISSING", analyze_policies(data, partial_config=False)["references"][0]["status"])

    def test_route_map_missing_acl_partial(self):
        data = document(maps=[{"name": "RM", "statements": [
            {"identifier": "10", "decision": "accept", "actions": [], "matches": [{"kind": "acl", "name": "GONE"}]}]}])
        self.assertEqual("UNKNOWN", analyze_policies(data)["references"][0]["status"])

    def test_duplicate_route_map_sequence(self):
        self.assertIn("DUPLICATE_ROUTE_MAP_SEQUENCE", codes(document(maps=[{"name": "RM", "statements": [
            {"identifier": "10", "decision": "accept", "actions": []},
            {"identifier": "10", "decision": "reject", "actions": []}]}])))

    def test_route_map_set_unobserved(self):
        self.assertIn("ROUTE_MAP_SET_NOT_OBSERVED", codes(document(maps=[{"name": "RM", "statements": [
            {"identifier": "10", "decision": "accept"}]}])))

    def test_route_map_unparsed(self):
        self.assertIn("ROUTE_MAP_UNPARSED_CLAUSES", codes(document(maps=[{"name": "RM", "statements": [
            {"identifier": "10", "decision": "accept", "actions": [], "unparsed_clauses": [{"raw": "set unknown"}]}]}])))

    def test_acl_attachment_refs(self):
        data = document(acls=[{"name": "ACL", "entries": []}], interfaces=[{"name": "Gi0"}])
        data["security"]["acl_attachments"] = [{"acl_name": "ACL", "interface_name": "Gi0", "direction": "ingress"}]
        self.assertEqual(2, len(analyze_policies(data)["references"]))
        self.assertNotIn("POLICY_REFERENCE_UNRESOLVED", codes(data))

    def test_bgp_route_map_reference(self):
        data = document(maps=[{"name": "IMPORT", "statements": []}], routing={"bgp": [{"local_as": 65000,
            "neighbors": [{"peer": "192.0.2.2", "import_policies": ["IMPORT"]}]}]})
        self.assertNotIn("POLICY_REFERENCE_UNRESOLVED", codes(data))

    def test_eigrp_removed_filter_ignored(self):
        data = document(routing={"eigrp": [{"filters": [{"kind": "acl", "reference": "OLD", "local_setting": "removed"}]}]})
        self.assertNotIn("POLICY_REFERENCE_UNRESOLVED", codes(data))

    def test_redistribution_map_missing(self):
        data = document(routing={"ospf": [{"redistributions": [{"route_map": "NOT_DEFINED"}]}]})
        self.assertIn("POLICY_REFERENCE_UNRESOLVED", codes(data))

    def test_empty_definitions_partial(self):
        self.assertIn("POLICY_CONTENT_NOT_OBSERVED", codes(document(acls=[{"name": "A"}])))


if __name__ == "__main__":
    unittest.main()
