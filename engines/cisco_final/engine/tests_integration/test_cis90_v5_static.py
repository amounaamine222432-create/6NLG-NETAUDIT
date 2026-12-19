"""Standalone V5 regressions: no TTP dependency, no device access."""
import unittest

from audit_engine.cis90_all import _first_family, _matching_interfaces, _second_family, _third_family
from parser.admin_secrets import redact_admin_secrets


class Cis90V5Static(unittest.TestCase):
    def test_v541_line_password_presence_survives_redaction(self):
        from parser.run_ttp import extract
        from normalizer.engine import normalize_captures
        cfg = ('hostname RISK-TEST\n'
               'line vty 0 4\n'
               ' password 0 DEMO_VALUE\n'
               ' login\n'
               ' transport input telnet\n')
        parsed = extract(cfg)
        self.assertFalse(any('password 0' in x.get('text', '')
                             for x in parsed.get('unmatched_lines', [])))
        normalized = normalize_captures(parsed)
        ir = normalized.get('ir', normalized) if isinstance(normalized, dict) else normalized
        if hasattr(ir, 'model_dump'):
            ir = ir.model_dump(mode='json')
        entries = (ir.get('system') or {}).get('management', {}).get('lines') or []
        self.assertTrue(any(x.get('name') == 'vty 0 4' and
                            x.get('password_configured') is True and
                            x.get('password_format') == '0' for x in entries))

    def test_v54_rsa_evidence_requires_explicit_modulus_size(self):
        from audit_engine.operational_evidence import normalize_evidence
        self.assertNotIn('rsa_modulus_bits', normalize_evidence({
            'show_crypto_key_mypubkey_rsa': 'Key Data:\n  deadbeef\n'}))
        evidence = normalize_evidence({'show_crypto_key_mypubkey_rsa': 'Key size: 2048 bits\n'})
        self.assertEqual(evidence['rsa_modulus_bits'], 2048)
        self.assertEqual(evidence['rsa_evidence_source'], 'show_crypto_key_mypubkey_rsa')
        with self.assertRaises(ValueError):
            normalize_evidence({'show_crypto_key_mypubkey_rsa': 'Key size: 1024 bits\nModulus size: 2048 bits'})
        with self.assertRaises(ValueError):
            normalize_evidence({'tftp_in_use': 'false'})

    def test_v54_urpf_explicit_interface_scope(self):
        doc = {'routing': {}, 'interfaces': [
            {'name': 'Gi0/0', 'urpf_enabled': True}, {'name': 'Gi0/1'}]}
        self.assertEqual(_third_family(doc, '3.1.4', True)['status'], 'UNKNOWN')
        scoped = _third_family(doc, '3.1.4', True, {'urpf_interfaces': ['Gi0/0']})
        self.assertEqual(scoped['status'], 'PASS')
        self.assertEqual(scoped['evidence_origin'], 'DECLARED_SCOPE_AND_STATIC_IR')
        self.assertEqual(_third_family(doc, '3.1.4', True,
                         {'urpf_interfaces': ['Gi0/1']})['status'], 'FAIL')
        self.assertEqual(_third_family(doc, '3.1.4', False,
                         {'urpf_interfaces': ['Gi0/1']})['status'], 'UNKNOWN')
        self.assertEqual(_third_family(doc, '3.1.4', True,
                         {'urpf_interfaces': ['Gi9/9']})['status'], 'UNKNOWN')

    def test_reopened_interface_preserves_eigrp_and_ospf_authentication(self):
        from parser.inventory import inventory
        from normalizer.engine import normalize_captures

        lines = [
            'interface GigabitEthernet0/1',
            ' ip address 192.168.50.1 255.255.255.0',
            ' ip authentication mode eigrp 100 md5',
            ' ip authentication key-chain eigrp 100 EIGRP-SECURE',
            'interface GigabitEthernet0/2',
            ' ip address 192.168.60.1 255.255.255.0',
            ' ip authentication mode eigrp 100 md5',
            ' ip authentication key-chain eigrp 100 EIGRP-SECURE',
            'router eigrp 100',
            ' network 192.168.50.0 0.0.0.255',
            ' network 192.168.60.0 0.0.0.255',
            'router ospf 10',
            ' passive-interface default',
            ' no passive-interface GigabitEthernet0/1',
            ' network 192.168.50.0 0.0.0.255 area 0',
            ' area 0 authentication message-digest',
            'interface GigabitEthernet0/1',
            ' ip ospf message-digest-key 1 md5 SECRET',
            'key chain EIGRP-SECURE',
            ' key 1',
            '  key-string SECRET',
        ]
        nodes = inventory('\n'.join(lines))
        definitions = [
            ('if_header', {'name': 'GigabitEthernet0/1'}),
            ('if_ipv4_address', {'address': '192.168.50.1', 'mask': '255.255.255.0'}),
            ('eigrp_if_authentication_md54', {'autonomous_system': 100, 'configured': True}),
            ('eigrp_if_authentication_key_chain4', {'autonomous_system': 100, 'key_chain': 'EIGRP-SECURE', 'configured': True}),
            ('if_header', {'name': 'GigabitEthernet0/2'}),
            ('if_ipv4_address', {'address': '192.168.60.1', 'mask': '255.255.255.0'}),
            ('eigrp_if_authentication_md54', {'autonomous_system': 100, 'configured': True}),
            ('eigrp_if_authentication_key_chain4', {'autonomous_system': 100, 'key_chain': 'EIGRP-SECURE', 'configured': True}),
            ('eigrp_header', {'identifier': '100'}),
            ('eigrp_network_wildcard', {'address': '192.168.50.0', 'wildcard_mask': '0.0.0.255'}),
            ('eigrp_network_wildcard', {'address': '192.168.60.0', 'wildcard_mask': '0.0.0.255'}),
            ('ospf_header', {'process': '10'}),
            ('ospf_passive', {'interface': 'default'}),
            ('ospf_no_passive', {'interface': 'GigabitEthernet0/1'}),
            ('ospf_network', {'address': '192.168.50.0', 'wildcard': '0.0.0.255', 'area': '0'}),
            ('auth_ospf_area_digest', {'area': '0', 'configured': True}),
            ('if_header', {'name': 'GigabitEthernet0/1'}),
            ('auth_if_ospf_md5_key', {'key_id': 1, 'secret_configured': True}),
            ('auth_key_chain', {'name': 'EIGRP-SECURE'}),
            ('auth_key_id', {'key_id': 1}),
            ('auth_key_string', {'secret_configured': True}),
        ]
        from parser.inventory import ancestors
        records = {}
        for line, (rule, values) in enumerate(definitions, 1):
            node = nodes[line]
            records[line] = dict(rule=rule, values=values, source_line=line,
                                 root_line=node.root, family=node.family,
                                 context_lines=[a.line for a in ancestors(node, nodes)])
        doc = normalize_captures({'nodes': nodes, 'records': records, 'official': {},
                                  'ambiguous_lines': set()}).model_dump(mode='json')
        self.assertEqual(len(doc['interfaces']), 2)
        classic = doc['routing'].get('eigrp_interfaces') or []
        self.assertEqual(len(classic), 2)
        self.assertTrue(all(x['authentication']['method'] == 'md5' for x in classic))
        self.assertTrue(all(x['authentication']['key_chain_reference'] == 'EIGRP-SECURE' for x in classic))
        ospf = doc['routing'].get('interface_authentication') or []
        self.assertTrue(any(x['protocol'] == 'ospf' and
                            x['authentication']['keys'][0]['secret_configured'] for x in ospf))
        for cid in ('3.3.1.8', '3.3.1.9', '3.3.2.2'):
            with self.subTest(rule=cid):
                self.assertEqual(_third_family(doc, cid, True)['status'], 'PASS')

    def test_identd_ios15_documented_default(self):
        doc = {'device': {'software_version': '15.2'},
               'system': {'management': {'ssh': {}}, 'ip_services': {},
                          'identity': {}, 'logging': {}, 'ntp': {},
                          'file_transfer': {'tftp': {}}}, 'interfaces': []}
        result = _second_family(doc, '2.1.5', True)
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(result['evidence_origin'], 'DOCUMENTED_DEFAULT')

    def test_tftp_undeclared_usage_not_false_fail(self):
        doc = {'device': {'software_version': '15.2'},
               'system': {'management': {'ssh': {}}, 'ip_services': {},
                          'identity': {}, 'logging': {}, 'ntp': {},
                          'file_transfer': {'tftp': {}}}, 'interfaces': []}
        self.assertEqual(_second_family(doc, '2.4.4', True)['status'], 'UNKNOWN')
        self.assertEqual(_second_family(doc, '2.4.4', True, {'tftp_in_use': True})['status'], 'FAIL')
        self.assertEqual(_second_family(doc, '2.4.4', True, {'tftp_in_use': False})['status'], 'NOT_APPLICABLE')

    def test_secret_redaction_preserves_verified_nondefault_marker(self):
        redacted = redact_admin_secrets('snmp-server community MONITORING RO 10\n')
        self.assertNotIn('MONITORING', redacted)
        self.assertIn('__SNMP_NONDEFAULT_VERIFIED__', redacted)
        self.assertEqual(redact_admin_secrets(redacted), redacted)

    def test_preredacted_community_remains_unverified(self):
        redacted = redact_admin_secrets('snmp-server community __ADMIN_SECRET_PRESENT__ RO 10\n')
        self.assertIn('__ADMIN_SECRET_PRESENT__', redacted)
        self.assertNotIn('__SNMP_NONDEFAULT_VERIFIED__', redacted)

    def test_verified_community_gets_both_cis_passes(self):
        doc = {'system': {'aaa': {'local_users': []}, 'management': {'lines': []},
                          'snmp': {'communities': [{
                              'identifier_redacted': True,
                              'weak_default_name': False,
                              'default_name_classification_verified': True}]}},
               'interfaces': []}
        deps = {'effective_vty': []}
        for cid in ('1.5.2', '1.5.3'):
            self.assertEqual(_first_family(doc, cid, True, deps)['status'], 'PASS')
            self.assertEqual(_first_family(doc, cid, False, deps)['status'], 'UNKNOWN')

    def test_unverified_community_does_not_get_a_pass(self):
        doc = {'system': {'aaa': {'local_users': []}, 'management': {'lines': []},
                          'snmp': {'communities': [{
                              'identifier_redacted': True, 'weak_default_name': False}]}},
               'interfaces': []}
        deps = {'effective_vty': []}
        for cid in ('1.5.2', '1.5.3'):
            self.assertEqual(_first_family(doc, cid, True, deps)['status'], 'UNKNOWN')

    def test_snmp_use_is_not_automatically_a_failure(self):
        doc = {'system': {'aaa': {'local_users': []}, 'management': {'lines': []},
                          'snmp': {'communities': [{'access': 'ro'}]}}, 'interfaces': []}
        deps = {'effective_vty': []}
        self.assertEqual(_first_family(doc, '1.5.1', True, deps)['status'], 'UNKNOWN')
        self.assertEqual(_first_family(doc, '1.5.1', True, deps,
                                      {'snmp_in_use': True})['status'], 'NOT_APPLICABLE')
        self.assertEqual(_first_family(doc, '1.5.1', True, deps,
                                      {'snmp_in_use': False})['status'], 'FAIL')

    def test_eigrp_interface_candidates_from_wildcard(self):
        interfaces = [
            {'name': 'Gi0/1', 'ipv4': {'addresses': [{'address': '192.168.10.1'}]}},
            {'name': 'Gi0/2', 'ipv4': {'addresses': [{'address': '203.0.113.2'}]}},
        ]
        processes = [{'networks': [{'address': '192.168.10.0', 'wildcard_mask': '0.0.0.255'}]}]
        self.assertEqual(_matching_interfaces(processes, interfaces), {'Gi0/1'})

    def test_no_tunnel_in_declared_complete_configuration(self):
        doc = {'routing': {}, 'interfaces': [{'name': 'Gi0/0', 'kind': 'physical'}],
               'system': {'ip_services': {}}}
        self.assertEqual(_third_family(doc, '3.1.3', True)['status'], 'PASS')
        self.assertEqual(_third_family(doc, '3.1.3', False)['status'], 'UNKNOWN')

    def test_ospf_only_nonpassive_interfaces(self):
        interfaces = [
            {'name': 'Gi0/1', 'ipv4': {'addresses': [{'address': '192.168.10.1'}]}},
            {'name': 'Gi0/2', 'ipv4': {'addresses': [{'address': '192.168.20.1'}]}},
        ]
        ospf = [{'passive_default': True, 'non_passive_interfaces': ['Gi0/1'],
                 'network_statements': [
                     {'prefix': '192.168.10.0/24'}, {'prefix': '192.168.20.0/24'}]}]
        result = _third_family({'routing': {'ospf': ospf}, 'interfaces': interfaces}, '3.3.2.2', True)
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['evaluated_interfaces'], ['Gi0/1'])


if __name__ == '__main__':
    unittest.main()
