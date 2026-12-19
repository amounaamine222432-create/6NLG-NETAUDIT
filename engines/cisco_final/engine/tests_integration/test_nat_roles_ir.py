"""Regression tests for Cisco IOS NAT interface role normalization."""
import unittest

from parser.run_ttp import extract
from normalizer.engine import normalize_captures


def normalize(text):
    return normalize_captures(extract(text, official=False)).model_dump(mode='json')


class NATRolesIntegrationTests(unittest.TestCase):
    def test_inside_outside_and_pat(self):
        ir = normalize('''
interface GigabitEthernet0/0
 ip nat inside
!
interface GigabitEthernet0/1
 ip nat outside
!
ip nat inside source list NAT-LAN interface GigabitEthernet0/1 overload
''')
        roles = {item['interface_name']: item['role']
                 for item in ir['nat']['interface_roles']}
        self.assertEqual(roles, {'GigabitEthernet0/0': 'inside',
                                 'GigabitEthernet0/1': 'outside'})
        self.assertEqual(ir['nat']['rules'][0]['type'], 'pat')
        self.assertEqual(ir['nat']['rules'][0]['acl_reference'], 'NAT-LAN')
        self.assertTrue(ir['nat']['rules'][0]['overload'])

    def test_later_role_replaces_previous(self):
        ir = normalize('''
interface GigabitEthernet0/0
 ip nat inside
 ip nat outside
''')
        roles = ir['nat']['interface_roles']
        self.assertEqual(len(roles), 1)
        self.assertEqual(roles[0]['role'], 'outside')

    def test_no_nat_role_does_not_invent_one(self):
        ir = normalize('''
interface GigabitEthernet0/0
 description LAN
''')
        self.assertIsNone(ir['nat']['interface_roles'])


if __name__ == '__main__':
    unittest.main()
