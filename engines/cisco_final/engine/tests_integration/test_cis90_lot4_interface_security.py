"""Lot 4 — observations de sécurité d'interface, sans verdict CIS."""
import unittest

from dependencies.interfaces import analyze_interfaces
from normalizer.engine import normalize_captures
from parser.run_ttp import extract


def normalized(config):
    records = extract(config, official=False)
    return records, normalize_captures(records).model_dump(mode='json')


class CIS90Lot4Tests(unittest.TestCase):
    def test_no_synthetic_interface_security(self):
        _, ir = normalized('interface GigabitEthernet0/0\n description WAN\n')
        row = ir['interfaces'][0]
        for name in ('proxy_arp', 'redirects', 'directed_broadcast_enabled', 'urpf_enabled'):
            self.assertIsNone(row[name], name)

    def test_proxy_arp_and_redirects_last_command_wins(self):
        _, ir = normalized('interface GigabitEthernet0/0\n no ip proxy-arp\n'
                           ' ip proxy-arp\n ip redirects\n no ip redirects\n')
        row = ir['interfaces'][0]
        self.assertIs(row['proxy_arp'], True)
        self.assertIs(row['redirects'], False)

    def test_directed_broadcast_acl_then_negation(self):
        _, ir = normalized('interface GigabitEthernet0/0\n ip directed-broadcast WAN-ACL\n'
                           ' no ip directed-broadcast\n')
        row = ir['interfaces'][0]
        self.assertIs(row['directed_broadcast_enabled'], False)
        self.assertIsNone(row['directed_broadcast_acl'])

    def test_urpf_strict_and_loose(self):
        _, ir = normalized('interface GigabitEthernet0/0\n'
                           ' ip verify unicast source reachable-via rx\n'
                           'interface GigabitEthernet0/1\n'
                           ' ip verify unicast source reachable-via any WAN-ACL\n')
        strict, loose = ir['interfaces']
        self.assertIs(strict['urpf_enabled'], True)
        self.assertEqual(strict['urpf_mode'], 'rx')
        self.assertEqual(loose['urpf_mode'], 'any')
        self.assertEqual(loose['urpf_acl'], 'WAN-ACL')

    def test_urpf_disabled_does_not_keep_old_binding(self):
        _, ir = normalized('interface GigabitEthernet0/0\n'
                           ' ip verify unicast source reachable-via rx\n'
                           ' no ip verify unicast source reachable-via rx\n')
        row = ir['interfaces'][0]
        self.assertIs(row['urpf_enabled'], False)
        self.assertIsNone(row['urpf_mode'])

    def test_security_acl_dependency_is_observation_only(self):
        document = {'contract_version': '1.0.0', 'interfaces': [
            {'name': 'GigabitEthernet0/0', 'kind': 'physical',
             'urpf_enabled': True, 'urpf_mode': 'any', 'urpf_acl': 'WAN-ACL'}],
            'security': {'acls': [{'name': 'WAN-ACL'}]}}
        result = analyze_interfaces(document, partial_config=False)
        self.assertEqual(result['interfaces'][0]['security_controls']['urpf_acl']['status'], 'RESOLVED')
        self.assertNotIn('URPF_ACL_UNRESOLVED', [x['code'] for x in result['diagnostics']])
        self.assertFalse(result['cis_verdicts_included'])
        document['security']['acls'] = []
        result = analyze_interfaces(document, partial_config=False)
        self.assertIn('URPF_ACL_UNRESOLVED', [x['code'] for x in result['diagnostics']])


if __name__ == '__main__':
    unittest.main()
