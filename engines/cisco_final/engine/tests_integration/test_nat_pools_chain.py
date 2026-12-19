"""End-to-end pool capture and normalization, to execute in the WSL venv."""
import unittest
from parser.run_ttp import extract
from normalizer.engine import normalize_captures


class NATPoolChainTests(unittest.TestCase):
    def test_pool_and_pat_references(self):
        source = '''
interface GigabitEthernet0/1
 ip nat outside
!
ip access-list standard NAT-LAN
 permit 192.168.10.0 0.0.0.255
!
ip nat pool POOL-VALID 203.0.113.10 203.0.113.20 netmask 255.255.255.0
ip nat pool POOL-UNUSED 198.51.100.10 198.51.100.20 netmask 255.255.255.0
ip nat inside source list NAT-LAN pool POOL-VALID overload
'''
        parsed = extract(source, official=False)
        ir = normalize_captures(parsed).model_dump(mode='json')
        self.assertEqual({x['name'] for x in ir['nat']['pools']},
                         {'POOL-VALID', 'POOL-UNUSED'})
        self.assertEqual(ir['nat']['rules'][0]['pool_reference'], 'POOL-VALID')
        self.assertTrue(ir['nat']['rules'][0]['overload'])


if __name__ == '__main__':
    unittest.main()
