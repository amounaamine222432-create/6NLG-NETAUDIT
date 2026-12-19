"""Lot 5 : gestion des attachements ACL IPv4/IPv6 par interface."""
import unittest

from dependencies.management import analyze_management
from normalizer.engine import normalize_captures
from parser.run_ttp import extract


def normalized(config):
    return normalize_captures(extract(config, official=False)).model_dump(mode='json')


class CIS90Lot5Tests(unittest.TestCase):
    def test_ipv4_acl_attached(self):
        ir = normalized('interface GigabitEthernet0/0\n ip access-group WAN-IN in\n')
        self.assertEqual(ir['interfaces'][0]['acl_ingress'], ['WAN-IN'])
        self.assertEqual(ir['security']['acl_attachments'][0]['acl_name'], 'WAN-IN')

    def test_ipv4_acl_redefinition_last_wins(self):
        ir = normalized('interface GigabitEthernet0/0\n ip access-group OLD in\n'
                        ' ip access-group NEW in\n')
        self.assertEqual(ir['interfaces'][0]['acl_ingress'], ['NEW'])
        self.assertEqual([x['acl_name'] for x in ir['security']['acl_attachments']], ['NEW'])

    def test_ipv4_acl_removed(self):
        ir = normalized('interface GigabitEthernet0/0\n ip access-group WAN-IN in\n'
                        ' no ip access-group WAN-IN in\n')
        self.assertFalse(ir['interfaces'][0].get('acl_ingress'))
        self.assertFalse(ir['security'].get('acl_attachments'))

    def test_acl_remove_does_not_delete_other_direction(self):
        ir = normalized('interface GigabitEthernet0/0\n ip access-group WAN-IN in\n'
                        ' ip access-group WAN-OUT out\n no ip access-group WAN-IN in\n')
        self.assertFalse(ir['interfaces'][0].get('acl_ingress'))
        self.assertEqual(ir['interfaces'][0]['acl_egress'], ['WAN-OUT'])
        self.assertEqual(len(ir['security']['acl_attachments']), 1)

    def test_ipv6_attachment_and_removal(self):
        ir = normalized('interface GigabitEthernet0/0\n ipv6 traffic-filter V6-IN in\n'
                        ' no ipv6 traffic-filter V6-IN in\n')
        self.assertFalse(ir['interfaces'][0].get('acl_ingress'))
        self.assertFalse(ir['security'].get('acl_attachments'))

    def test_reindex_other_interface_remains(self):
        ir = normalized('interface GigabitEthernet0/0\n ip access-group FIRST in\n'
                        ' no ip access-group FIRST in\n'
                        'interface GigabitEthernet0/1\n ip access-group SECOND in\n')
        self.assertEqual([x['acl_name'] for x in ir['security']['acl_attachments']], ['SECOND'])

    def test_unresolved_reference_removed_from_dependency_diagnostics(self):
        ir = normalized('interface GigabitEthernet0/0\n ip access-group NOT-DEFINED in\n'
                        ' no ip access-group NOT-DEFINED in\n')
        report = analyze_management(ir, partial_config=False)
        self.assertNotIn('ACL_ATTACHMENT_UNRESOLVED', [d['code'] for d in report['diagnostics']])
        self.assertFalse(report['cis_verdicts_included'])


if __name__ == '__main__':
    unittest.main()
