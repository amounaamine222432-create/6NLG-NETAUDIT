"""AAA/SSH/VTY/ACL dependency contract tests (no TTP dependency required)."""

import unittest
from pathlib import Path
import json

from dependencies.management import analyze_management


def model(*, lines=None, acls=None, users=None, aaa_enabled=None, method_lists=None,
          groups=None, attachments=None):
    return {"contract_version": "1.0.0", "system": {
        "aaa": {"enabled": aaa_enabled, "local_users": users, "server_groups": groups,
                "authentication_method_lists": method_lists},
        "management": {"ssh": {"version": 2}, "lines": lines}},
        "security": {"acls": acls, "acl_attachments": attachments}}


class ManagementDependenciesTests(unittest.TestCase):
    def test_vty_acl_is_resolved(self):
        doc = model(lines=[{"name": "vty 0 4", "allowed_transports": ["ssh"],
                            "access_list": "ADMIN"}], acls=[{"name": "ADMIN"}])
        result = analyze_management(doc)
        self.assertEqual(len(result["effective_vty"]), 5)
        self.assertTrue(all(row["acl"]["status"] == "RESOLVED"
                            for row in result["effective_vty"]))

    def test_undefined_acl_is_unknown_in_partial_config(self):
        doc = model(lines=[{"name": "vty 0 4", "access_list": "ADMIN"}])
        result = analyze_management(doc)
        self.assertEqual(result["effective_vty"][0]["acl"]["status"], "UNKNOWN")

    def test_undefined_acl_is_missing_for_complete_config(self):
        doc = model(lines=[{"name": "vty 0 4", "access_list": "ADMIN"}])
        result = analyze_management(doc, partial_config=False)
        self.assertEqual(result["effective_vty"][0]["acl"]["status"], "MISSING")

    def test_vty_ranges_overlay_last_transport_but_keep_acl(self):
        doc = model(lines=[{"name": "vty 0 4", "allowed_transports": ["telnet"],
                            "access_list": "ADMIN"},
                           {"name": "vty 2 3", "allowed_transports": ["ssh"]}],
                    acls=[{"name": "ADMIN"}])
        result = analyze_management(doc)
        rows = {row["number"]: row for row in result["effective_vty"]}
        self.assertEqual(rows[1]["allowed_transports"], ["telnet"])
        self.assertEqual(rows[2]["allowed_transports"], ["ssh"])
        self.assertEqual(rows[3]["allowed_transports"], ["ssh"])
        self.assertEqual(rows[4]["allowed_transports"], ["telnet"])
        self.assertEqual(rows[2]["acl"]["status"], "RESOLVED")
        self.assertEqual(len([r for r in result["diagnostics"]
                              if r["code"] == "OVERLAPPING_VTY_RANGE"]), 2)

    def test_explicit_empty_transport_overrides_old(self):
        doc = model(lines=[{"name": "vty 0 4", "allowed_transports": ["ssh"]},
                           {"name": "vty 2 2", "allowed_transports": []}])
        rows = {r["number"]: r for r in analyze_management(doc)["effective_vty"]}
        self.assertEqual(rows[2]["allowed_transports"], [])
        self.assertEqual(rows[1]["allowed_transports"], ["ssh"])

    def test_local_auth_detects_account_presence(self):
        doc = model(lines=[{"name": "vty 0 4", "authentication": {"method": "local"}}],
                    users=[{"username": "admin"}])
        self.assertEqual(analyze_management(doc)["effective_vty"][0]["local_account"], "PRESENT")

    def test_local_auth_without_user_is_unknown_for_partial(self):
        doc = model(lines=[{"name": "vty 0 4", "authentication": {"method": "local"}}])
        self.assertEqual(analyze_management(doc)["effective_vty"][0]["local_account"], "UNKNOWN")

    def test_aaa_list_reference_and_disabled_mode(self):
        doc = model(lines=[{"name": "vty 0 4", "authentication": {
            "method": "aaa", "method_list": "REMOTE"}}], aaa_enabled=False,
            method_lists=[{"name": "REMOTE", "service": "login", "methods": []}])
        row = analyze_management(doc)["effective_vty"][0]
        self.assertEqual(row["aaa_mode"], "DISABLED")
        self.assertEqual(row["aaa_method_list"]["status"], "RESOLVED")
        self.assertIn("AAA_METHOD_REFERENCED_WHILE_DISABLED",
                      {item["code"] for item in analyze_management(doc)["diagnostics"]})

    def test_named_aaa_group_reference(self):
        doc = model(groups=[{"name": "SEC-GROUP", "protocol": "radius"}],
                    method_lists=[{"name": "REMOTE", "service": "login", "methods": [
                        {"method": "group", "group_reference": "SEC-GROUP"}]}])
        result = analyze_management(doc)
        self.assertEqual(result["aaa_groups"][0]["groups"][0]["status"], "RESOLVED")

    def test_missing_named_aaa_group(self):
        doc = model(method_lists=[{"name": "REMOTE", "service": "login", "methods": [
            {"method": "group", "group_reference": "MISSING-GROUP"}]}])
        result = analyze_management(doc, partial_config=False)
        self.assertEqual(result["aaa_groups"][0]["groups"][0]["status"], "MISSING")

    def test_aaa_group_member_server_reference(self):
        doc = model(groups=[{"name": "SEC-GROUP", "protocol": "radius",
                             "servers": [{"name": "RADIUS-A"}]}])
        doc["system"]["aaa"]["servers"] = [{"protocol": "radius", "name": "RADIUS-A"}]
        item = analyze_management(doc, partial_config=False)["aaa_server_groups"][0]
        self.assertEqual(item["servers"][0]["status"], "RESOLVED")

    def test_aaa_group_missing_member_server(self):
        doc = model(groups=[{"name": "SEC-GROUP", "protocol": "radius",
                             "servers": [{"name": "RADIUS-A"}]}])
        item = analyze_management(doc, partial_config=False)["aaa_server_groups"][0]
        self.assertEqual(item["servers"][0]["status"], "MISSING")

    def test_group_radius_is_protocol_selector(self):
        doc = model(method_lists=[{"name": "default", "service": "login", "methods": [
            {"method": "group", "group_protocol": "radius"}]}])
        self.assertEqual(analyze_management(doc)["aaa_groups"][0]["groups"][0]["status"],
                         "PROTOCOL_SELECTOR")

    def test_invalid_vty_range_not_materialized(self):
        doc = model(lines=[{"name": "vty 8 3", "allowed_transports": ["ssh"]}])
        result = analyze_management(doc)
        self.assertEqual(result["effective_vty"], [])
        self.assertEqual(result["diagnostics"][0]["code"], "INVALID_VTY_RANGE")

    def test_acl_interface_attachment_reference(self):
        doc = model(attachments=[{"acl_name": "NO-ACL", "interface_name": "GigabitEthernet0/0",
                                  "direction": "ingress"}])
        result = analyze_management(doc, partial_config=False)
        self.assertEqual(result["diagnostics"][0]["reference"]["status"], "MISSING")

    def test_input_is_not_mutated(self):
        doc = model(lines=[{"name": "vty 0 1", "allowed_transports": ["ssh"]}])
        before = repr(doc)
        analyze_management(doc)
        self.assertEqual(repr(doc), before)

    def test_wrong_contract_is_rejected(self):
        with self.assertRaises(ValueError):
            analyze_management({"contract_version": "2.0"})

    def test_ios15_reference_fixture_resolves_acl(self):
        path = Path(__file__).resolve().parents[1] / "Test/01_IOS15_EDGE_MULTIPROTOCOL_adapte.json"
        report = analyze_management(json.loads(path.read_text(encoding="utf-8")))
        self.assertEqual(len(report["effective_vty"]), 16)
        self.assertEqual({item["acl"]["status"] for item in report["effective_vty"]}, {"RESOLVED"})

    def test_iosxe17_reference_fixture_resolves_default_aaa(self):
        path = Path(__file__).resolve().parents[1] / "Test/02_IOSXE17_PE_L3VPN_QOS_adapte.json"
        report = analyze_management(json.loads(path.read_text(encoding="utf-8")))
        self.assertEqual(len(report["effective_vty"]), 5)
        self.assertEqual({item["aaa_method_list"]["status"] for item in report["effective_vty"]}, {"RESOLVED"})

    def test_enable_method_list_does_not_resolve_login_reference(self):
        doc = model(lines=[{"name": "vty 0 4", "authentication": {
            "method": "aaa", "method_list": "REMOTE"}}],
            method_lists=[{"name": "REMOTE", "service": "enable", "methods": []}])
        self.assertEqual(analyze_management(doc, partial_config=False)["effective_vty"][0]
                         ["aaa_method_list"]["status"], "MISSING")


if __name__ == "__main__":
    unittest.main()
