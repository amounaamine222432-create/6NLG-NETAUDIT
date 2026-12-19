"""Décisions CIS90 ciblées sur contrat IR -> audit.

Ces tests ne prétendent pas remplacer les oracles indépendants des 87 règles.
"""
import unittest

from audit_engine.cis90_all import evaluate_cis90
from tests_integration.test_cis90_all import base


def audit(ir):
    result = evaluate_cis90(ir, partial_config=True)
    return {item['cis_id']: item for item in result['automated']}, result


class FinalTargetedDecisions(unittest.TestCase):
    def check(self, path, value, control, expected):
        ir = base()
        node = ir
        for part in path[:-1]:
            node = node[part]
        node[path[-1]] = value
        verdicts, report = audit(ir)
        self.assertEqual(verdicts[control]['status'], expected,
                         f"{control}: {verdicts[control]}")
        self.assertEqual(len(report['automated']), 87)
        self.assertEqual(len(report['manual']), 3)

    def test_aaa_explicit_negation(self):
        self.check(('system', 'aaa', 'enabled'), True, '1.1.1', 'PASS')
        self.check(('system', 'aaa', 'enabled'), False, '1.1.1', 'FAIL')
        self.check(('system', 'aaa', 'enabled'), None, '1.1.1', 'UNKNOWN')

    def test_snmp_defaults_are_independent(self):
        self.check(('system', 'snmp', 'communities'),
                   [{'weak_default_kind': 'private', 'access': 'ro'}], '1.5.2', 'FAIL')
        self.check(('system', 'snmp', 'communities'),
                   [{'weak_default_kind': 'public', 'access': 'ro'}], '1.5.3', 'FAIL')
        self.check(('system', 'snmp', 'enabled'), False, '1.5.1', 'PASS')

    def test_source_routing_explicit_opposites(self):
        self.check(('system', 'ip_services', 'source_routing'), False, '3.1.1', 'PASS')
        self.check(('system', 'ip_services', 'source_routing'), True, '3.1.1', 'FAIL')
        self.check(('system', 'ip_services', 'source_routing'), None, '3.1.1', 'UNKNOWN')

    def test_ssh_explicit_version_and_missing(self):
        self.check(('system', 'management', 'ssh', 'version'), 2, '2.1.1.2', 'PASS')
        self.check(('system', 'management', 'ssh', 'version'), 1, '2.1.1.2', 'FAIL')
        self.check(('system', 'management', 'ssh', 'version'), None, '2.1.1.2', 'UNKNOWN')

    def test_snmp_acl_reference_present_and_missing(self):
        ir = base()
        ir['system']['snmp']['communities'] = [{'access': 'ro', 'access_list': 'SNMP_ALLOWED'}]
        ir['security']['acls'] = [{'name': 'SNMP_ALLOWED', 'family': 'ipv4', 'entries': []}]
        self.assertEqual(audit(ir)[0]['1.5.5']['status'], 'PASS')
        ir['security']['acls'] = []
        self.assertEqual(audit(ir)[0]['1.5.5']['status'], 'FAIL')

    def test_eigrp_named_chain_reference_present_and_missing(self):
        ir = base()
        ir['routing']['key_chains'] = [{'name': 'EIGRP_KEYS', 'keys': []}]
        ir['routing']['eigrp'] = [{
            'name': 'EDGE', 'mode': 'named',
            'address_families': [{'afi': 'ipv4', 'autonomous_system': 100, 'interface_settings': [
                {'interface': 'default', 'authentication': {
                    'method': 'md5', 'key_chain_reference': 'EIGRP_KEYS'}}]}]}]
        self.assertEqual(audit(ir)[0]['3.3.1.6']['status'], 'PASS')
        ir['routing']['key_chains'] = []
        self.assertEqual(audit(ir)[0]['3.3.1.6']['status'], 'FAIL')

    def test_bgp_neighbor_direct_password(self):
        ir = base()
        ir['routing']['bgp'] = [{'local_as': 65001, 'neighbors': [
            {'peer': '192.0.2.1', 'authentication': {'secret_configured': True}}]}]
        self.assertEqual(audit(ir)[0]['3.3.4.1']['status'], 'PASS')
        ir['routing']['bgp'][0]['neighbors'][0]['authentication']['secret_configured'] = False
        self.assertEqual(audit(ir)[0]['3.3.4.1']['status'], 'UNKNOWN')

    def test_operational_evidence_not_fabricated(self):
        ir = base()
        results = audit(ir)[0]
        self.assertEqual(results['1.2.10']['status'], 'UNKNOWN')
        self.assertEqual(results['3.1.3']['status'], 'UNKNOWN')
        self.assertIn('evidence_required', results['1.2.10'])

    def test_no_mutation_of_manual_scope(self):
        _, result = audit(base())
        self.assertEqual({x['cis_id'] for x in result['manual']},
                         {'3.1.2', '3.2.1', '3.2.2'})
        self.assertTrue(all(x['status'] == 'MANUAL_REVIEW_REQUIRED'
                            for x in result['manual']))


if __name__ == '__main__':
    unittest.main()
