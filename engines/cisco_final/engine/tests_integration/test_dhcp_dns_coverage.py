"""Functional regression for DHCP pool contexts and DNS lookup negation."""
import unittest

from parser.run_ttp import extract
from normalizer.engine import normalize_captures


CONFIG = """no ip domain-lookup
ip dhcp excluded-address 192.168.10.1 192.168.10.20
ip dhcp pool DHCP-USERS
 network 192.168.10.0 255.255.255.0
 default-router 192.168.10.1
 dns-server 8.8.8.8
 domain-name 6nlg.local
 lease 7
"""


class DHCPDNSTests(unittest.TestCase):
    def test_eight_captures_and_context(self):
        parsed = extract(CONFIG, official=False)
        self.assertEqual(len(parsed['records']), 8)
        self.assertEqual(parsed['ambiguous_lines'], set())
        for line in range(4, 9):
            self.assertEqual(parsed['records'][line]['context_lines'], [3])

    def test_normalized_contract(self):
        model = normalize_captures(extract(CONFIG, official=False)).model_dump(mode='json')
        self.assertIs(model['system']['dns']['lookup_enabled'], False)
        self.assertEqual(model['system']['dhcp']['exclusions'][0]['end_address'], '192.168.10.20')
        pool = model['system']['dhcp']['pools'][0]
        self.assertEqual(pool['name'], 'DHCP-USERS')
        self.assertEqual(pool['network_address'], '192.168.10.0')
        self.assertEqual(pool['network_mask'], '255.255.255.0')
        self.assertEqual(pool['default_routers'], ['192.168.10.1'])
        self.assertEqual(pool['dns_servers'], ['8.8.8.8'])
        self.assertEqual(pool['domain_name'], '6nlg.local')
        self.assertEqual(pool['lease_days'], 7)

    def test_dhcp_child_outside_pool_not_accepted(self):
        parsed = extract('default-router 192.168.10.1\n', official=False)
        self.assertNotIn(1, parsed['records'])

    def test_root_lookup_does_not_capture_pool_domain(self):
        parsed = extract('ip dhcp pool A\n domain-name example.test\n', official=False)
        self.assertEqual(parsed['records'][2]['rule'], 'services_dhcp_domain')


if __name__ == '__main__':
    unittest.main()
