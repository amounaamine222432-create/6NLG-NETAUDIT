"""Extended DHCP/DNS regression: recognition, values, scopes, and IR."""
import unittest

from parser.run_ttp import extract
from normalizer.engine import normalize_captures


def parsed(config):
    return extract(config, official=False)


def normalized(config):
    return normalize_captures(parsed(config)).model_dump(mode='json')


class DHCPDNSExtendedTests(unittest.TestCase):
    def test_multiple_pools_with_isolated_contexts(self):
        config = ("ip dhcp pool USERS\n network 10.10.0.0 255.255.255.0\n"
                  " default-router 10.10.0.1\n dns-server 1.1.1.1 8.8.8.8\n"
                  "ip dhcp pool GUEST\n network 10.20.0.0 255.255.255.0\n"
                  " default-router 10.20.0.1\n domain-name guest.example\n")
        p = parsed(config)
        self.assertEqual(len(p['records']), 8)
        self.assertEqual(p['records'][4]['context_lines'], [1])
        self.assertEqual(p['records'][8]['context_lines'], [5])
        pools = normalized(config)['system']['dhcp']['pools']
        self.assertEqual([x['name'] for x in pools], ['USERS', 'GUEST'])
        self.assertEqual(pools[0]['dns_servers'], ['1.1.1.1', '8.8.8.8'])
        self.assertEqual(pools[1]['default_routers'], ['10.20.0.1'])
        self.assertIsNone(pools[1]['dns_servers'])

    def test_excluded_single_range_and_multiple_entries(self):
        cfg = ('ip dhcp excluded-address 10.1.1.1\n'
               'ip dhcp excluded-address 10.1.1.10 10.1.1.30\n'
               'ip dhcp excluded-address 10.2.2.1\n')
        p = parsed(cfg)
        self.assertEqual(len(p['records']), 3)
        self.assertEqual([p['records'][i]['rule'] for i in (1, 2, 3)],
                         ['services_dhcp_excluded_single', 'services_dhcp_excluded_range',
                          'services_dhcp_excluded_single'])
        e = normalized(cfg)['system']['dhcp']['exclusions']
        self.assertEqual([x['end_address'] for x in e], [None, '10.1.1.30', None])

    def test_partial_pool_does_not_inherit_previous_pool(self):
        cfg = ('ip dhcp pool FIRST\n dns-server 8.8.8.8\n'
               'ip dhcp pool EMPTY\n'
               'ip dhcp pool THIRD\n domain-name domain.test\n')
        pools = normalized(cfg)['system']['dhcp']['pools']
        self.assertEqual(len(pools), 3)
        self.assertIsNone(pools[1]['dns_servers'])
        self.assertIsNone(pools[2]['dns_servers'])
        self.assertEqual(pools[2]['domain_name'], 'domain.test')

    def test_repeated_pool_header_reuses_same_entity(self):
        cfg = ('ip dhcp pool A\n network 10.0.0.0 255.255.255.0\n'
               'ip dhcp pool B\n dns-server 1.1.1.1\n'
               'ip dhcp pool A\n default-router 10.0.0.1\n')
        pools = normalized(cfg)['system']['dhcp']['pools']
        self.assertEqual(len(pools), 2)
        self.assertEqual(pools[0]['default_routers'], ['10.0.0.1'])
        self.assertEqual(pools[1]['dns_servers'], ['1.1.1.1'])

    def test_last_explicit_field_wins(self):
        cfg = ('ip dhcp pool A\n dns-server 1.1.1.1\n'
               ' dns-server 8.8.8.8 9.9.9.9\n'
               ' domain-name first.test\n domain-name second.test\n')
        pool = normalized(cfg)['system']['dhcp']['pools'][0]
        self.assertEqual(pool['dns_servers'], ['8.8.8.8', '9.9.9.9'])
        self.assertEqual(pool['domain_name'], 'second.test')

    def test_dns_lookup_negations_both_spellings(self):
        for line in ('no ip domain-lookup', 'no ip domain lookup'):
            with self.subTest(line=line):
                p = parsed(line + '\n')
                self.assertEqual(len(p['records']), 1)
                self.assertFalse(normalized(line + '\n')['system']['dns']['lookup_enabled'])

    def test_dns_global_server_multiple_values(self):
        cfg = 'ip name-server 1.1.1.1 8.8.8.8\nip name-server 9.9.9.9\n'
        self.assertEqual(normalized(cfg)['system']['dns']['servers'],
                         ['1.1.1.1', '8.8.8.8', '9.9.9.9'])

    def test_dns_domain_name_both_spellings(self):
        for cmd in ('ip domain-name corp.example', 'ip domain name corp.example'):
            with self.subTest(cmd=cmd):
                self.assertEqual(normalized(cmd + '\n')['system']['identity']['domain_name'], 'corp.example')

    def test_dns_domain_not_dhcp_pool_domain(self):
        cfg = ('ip domain-name corp.example\nip dhcp pool A\n'
               ' domain-name users.example\n')
        n = normalized(cfg)['system']
        self.assertEqual(n['identity']['domain_name'], 'corp.example')
        self.assertEqual(n['dhcp']['pools'][0]['domain_name'], 'users.example')

    def test_orphan_children_rejected(self):
        for cmd in ('network 10.0.0.0 255.255.255.0', 'default-router 10.0.0.1',
                    'dns-server 8.8.8.8', 'domain-name orphan.test', 'lease 3'):
            with self.subTest(cmd=cmd):
                self.assertEqual(parsed(cmd + '\n')['records'], {})

    def test_children_in_unrelated_context_rejected(self):
        cfg = ('interface GigabitEthernet0/1\n'
               ' description something\n'
               ' dns-server 8.8.8.8\n'
               ' domain-name wrong.test\n'
               'router ospf 1\n network 10.0.0.0 0.0.0.255 area 0\n')
        p = parsed(cfg)
        self.assertNotIn(3, p['records'])
        self.assertNotIn(4, p['records'])

    def test_global_exclusion_outside_pool_only(self):
        cfg = ('ip dhcp pool A\n ip dhcp excluded-address 10.0.0.1\n'
               'ip dhcp excluded-address 10.0.0.2\n')
        p = parsed(cfg)
        self.assertNotIn(2, p['records'])
        self.assertEqual(normalized(cfg)['system']['dhcp']['exclusions'][0]['start_address'], '10.0.0.2')

    def test_pool_lease_integer(self):
        cfg = 'ip dhcp pool A\n lease 7\n'
        self.assertEqual(normalized(cfg)['system']['dhcp']['pools'][0]['lease_days'], 7)

    def test_no_ambiguous_matches_for_complete_config(self):
        cfg = ('no ip domain-lookup\nip name-server 9.9.9.9\n'
               'ip dhcp excluded-address 10.0.0.1 10.0.0.10\n'
               'ip dhcp pool A\n network 10.0.0.0 255.255.255.0\n'
               ' default-router 10.0.0.1 10.0.0.2\n'
               ' dns-server 8.8.8.8 1.1.1.1\n domain-name local.test\n lease 5\n'
               'ip dhcp pool B\n network 10.1.0.0 255.255.255.0\n')
        p = parsed(cfg)
        self.assertEqual(p['ambiguous_lines'], set())
        self.assertEqual(len(p['records']), 11)
        self.assertEqual(p['records'][7]['context_lines'], [4])
        self.assertEqual(p['records'][11]['context_lines'], [10])


if __name__ == '__main__':
    unittest.main()
