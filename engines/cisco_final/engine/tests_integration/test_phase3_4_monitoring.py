import copy
import json
from pathlib import Path
import unittest

from dependencies.monitoring import analyze_monitoring

ROOT = Path(__file__).resolve().parents[1]


def document(system=None, interfaces=None, vrfs=None, acls=None):
    return {"contract_version": "1.0.0", "system": system or {},
            "interfaces": interfaces or [], "network_instances": vrfs or [],
            "security": {"acls": acls or []}}


def analyze(d, complete=False):
    return analyze_monitoring(d, partial_config=not complete)


def codes(d, complete=False):
    return [x["code"] for x in analyze(d, complete)["diagnostics"]]


class MonitoringDependenciesTests(unittest.TestCase):
    def test_contract_version(self):
        with self.assertRaises(ValueError):
            analyze({"contract_version": "2"})

    def test_not_mutated(self):
        d = document({"ntp": {"servers": [{"address": "192.0.2.1"}]}})
        before = copy.deepcopy(d)
        analyze(d)
        self.assertEqual(d, before)

    def test_no_cis_verdict(self):
        self.assertFalse(analyze(document())["cis_verdicts_included"])

    def test_syslog_source_exists(self):
        d = document({"logging": {"source_interface": "Lo0"}}, interfaces=[{"name": "Lo0"}])
        self.assertEqual(analyze(d)["syslog"]["source_interface"]["status"], "RESOLVED")

    def test_syslog_source_missing_complete(self):
        d = document({"logging": {"source_interface": "Lo9"}})
        self.assertEqual(analyze(d, True)["syslog"]["source_interface"]["status"], "MISSING")

    def test_syslog_source_unknown_partial(self):
        d = document({"logging": {"source_interface": "Lo9"}})
        self.assertEqual(analyze(d)["syslog"]["source_interface"]["status"], "UNKNOWN")

    def test_syslog_ip_endpoint(self):
        d = document({"logging": {"destinations": [{"address": "192.0.2.10", "port": 514, "transport": "udp"}]}})
        self.assertEqual(analyze(d)["syslog"]["destinations"][0]["endpoint"]["kind"], "ip")

    def test_syslog_dns_endpoint(self):
        d = document({"logging": {"destinations": [{"address": "logs.example.org"}]}})
        self.assertEqual(analyze(d)["syslog"]["destinations"][0]["endpoint"]["kind"], "hostname")

    def test_syslog_duplicate_is_informational(self):
        row = {"address": "192.0.2.1", "transport": "udp", "port": 514}
        d = document({"logging": {"destinations": [row, row]}})
        self.assertIn("SYSLOG_DUPLICATE_DESTINATION", codes(d))

    def test_syslog_tls_without_port(self):
        d = document({"logging": {"destinations": [{"address": "192.0.2.1", "transport": "tls"}]}})
        self.assertIn("SYSLOG_TLS_PORT_UNSPECIFIED", codes(d))

    def test_ntp_source_resolved(self):
        d = document({"ntp": {"source_interface": "Lo0"}}, interfaces=[{"name": "Lo0"}])
        self.assertEqual(analyze(d)["ntp"]["source_interface"]["status"], "RESOLVED")

    def test_ntp_server_vrf_resolved(self):
        d = document({"ntp": {"servers": [{"address": "192.0.2.2", "network_instance": "BLUE"}]}},
                     vrfs=[{"name": "BLUE"}])
        self.assertEqual(analyze(d)["ntp"]["servers"][0]["vrf"]["status"], "RESOLVED")

    def test_ntp_server_vrf_missing(self):
        d = document({"ntp": {"servers": [{"address": "192.0.2.2", "network_instance": "BLUE"}]}})
        self.assertIn("VRF_UNRESOLVED", codes(d, True))

    def test_ntp_server_source_missing(self):
        d = document({"ntp": {"servers": [{"address": "192.0.2.2", "source_interface": "Lo9"}]}})
        self.assertIn("INTERFACE_UNRESOLVED", codes(d, True))

    def test_ntp_server_dns_valid(self):
        d = document({"ntp": {"servers": [{"address": "pool.ntp.org"}]}})
        self.assertEqual(analyze(d)["ntp"]["servers"][0]["endpoint"]["kind"], "hostname")

    def test_ntp_disabled_server_is_observation(self):
        d = document({"ntp": {"enabled": False, "servers": [{"address": "192.0.2.2"}]}})
        self.assertIn("NTP_SERVERS_WHILE_DISABLED", codes(d))

    def test_snmp_acl_resolved(self):
        d = document({"snmp": {"communities": [{"identifier_redacted": True, "access_list": "MGMT", "access": "ro"}]}},
                     acls=[{"name": "MGMT"}])
        self.assertEqual(analyze(d)["snmp"]["communities"][0]["acl"]["status"], "RESOLVED")

    def test_snmp_acl_missing(self):
        d = document({"snmp": {"communities": [{"identifier_redacted": True, "access_list": "MGMT"}]}})
        self.assertIn("ACL_UNRESOLVED", codes(d, True))

    def test_snmp_redaction_preserved(self):
        d = document({"snmp": {"communities": [{"identifier_redacted": True, "access": "rw"}]}})
        row = analyze(d)["snmp"]["communities"][0]
        self.assertTrue(row["identifier_redacted"])
        self.assertNotIn("community", row)

    def test_snmp_group_undefined_in_partial_config(self):
        d = document({"snmp": {"users": [{"username": "alice", "version": "3", "group_reference": "OPS"}]}})
        self.assertEqual(analyze(d)["snmp"]["users"][0]["group"]["status"], "UNKNOWN")

    def test_snmp_group_resolved(self):
        d = document({"snmp": {"groups": [{"name": "OPS", "security_level": "priv"}],
                               "users": [{"username": "alice", "version": "3", "group_reference": "OPS"}]}})
        self.assertEqual(analyze(d)["snmp"]["users"][0]["group"]["status"], "RESOLVED")

    def test_ntp_key_reference_and_trust(self):
        d = document({"ntp": {"authentication_keys": [{"key_id": 10, "algorithm": "md5"}],
                               "trusted_key_ids": [10],
                               "servers": [{"address": "192.0.2.10", "authentication_key_id": 10}]}})
        self.assertEqual(analyze(d)["ntp"]["servers"][0]["authentication_key"]["status"], "RESOLVED")
        self.assertNotIn("NTP_KEY_NOT_TRUSTED", codes(d))

    def test_ntp_missing_key_diagnostic(self):
        d = document({"ntp": {"servers": [{"address": "192.0.2.10", "authentication_key_id": 20}]}})
        self.assertIn("NTP_KEY_UNRESOLVED", codes(d, True))

    def test_snmp_version_consistency(self):
        d = document({"snmp": {"versions": ["2c"], "users": [{"username": "alice", "version": "3"}]}})
        self.assertIn("SNMP_VERSION_INCONSISTENCY", codes(d))

    def test_empty_sections(self):
        result = analyze(document())
        self.assertEqual(result["ntp"]["servers"], [])
        self.assertEqual(result["syslog"]["destinations"], [])

    def test_ios15_reference(self):
        d = json.loads((ROOT / "Test/01_IOS15_EDGE_MULTIPROTOCOL_adapte.json").read_text())
        self.assertEqual(analyze(d)["schema_version"], "6nlg.dependency.monitoring.v1")

    def test_iosxe_reference(self):
        d = json.loads((ROOT / "Test/02_IOSXE17_PE_L3VPN_QOS_adapte.json").read_text())
        self.assertIn("snmp", analyze(d))


if __name__ == "__main__":
    unittest.main()
