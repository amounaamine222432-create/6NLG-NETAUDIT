"""NAT pool schema and conservative reference diagnostics."""
import unittest
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

from schemas.router_contract_v1 import NATPool, NAT

# Load the pure checker without importing unrelated normalization dependencies.
module_spec = spec_from_file_location('nat_validation', Path(__file__).resolve().parents[1]
                                      / 'normalizer/domains/nat_validation.py')
nat_validation = module_from_spec(module_spec)
module_spec.loader.exec_module(nat_validation)
validate_nat_dependencies = nat_validation.validate_nat_dependencies


class NATDependenciesTests(unittest.TestCase):
    def setUp(self):
        self.ir = {
            'nat': {
                'pools': [dict(name='POOL-VALID', start_address='203.0.113.10',
                               end_address='203.0.113.20', netmask='255.255.255.0'),
                          dict(name='POOL-UNUSED', start_address='198.51.100.10',
                               end_address='198.51.100.20', netmask='255.255.255.0')],
                'rules': [dict(type='pat', acl_reference='NAT-LAN',
                               pool_reference='POOL-VALID', egress_interface='Gi0/1')],
                'interface_roles': [dict(interface_name='Gi0/1', role='outside')],
            },
            'interfaces': [dict(name='Gi0/1')],
            'security': {'acls': [dict(name='NAT-LAN')]},
        }

    def test_nat_pool_contract(self):
        pool = NATPool.model_validate(self.ir['nat']['pools'][0])
        self.assertEqual(pool.name, 'POOL-VALID')
        self.assertEqual(NAT(pools=[pool]).pools[0].name, 'POOL-VALID')

    def test_invalid_pool_range(self):
        with self.assertRaises(ValueError):
            NATPool(name='BAD', start_address='203.0.113.20',
                    end_address='203.0.113.10', netmask='255.255.255.0')

    def test_unused_pool_only(self):
        issues = validate_nat_dependencies(self.ir)
        self.assertEqual([x['code'] for x in issues], ['UNUSED_NAT_POOL'])

    def test_missing_acl_pool_interface(self):
        self.ir['nat']['rules'][0].update(
            acl_reference='UNKNOWN-ACL', pool_reference='UNKNOWN-POOL',
            egress_interface='Gi0/99')
        issues = validate_nat_dependencies(self.ir)
        codes = {x['code'] for x in issues}
        self.assertTrue({'UNRESOLVED_ACL', 'UNRESOLVED_POOL',
                         'UNRESOLVED_INTERFACE', 'UNUSED_NAT_POOL'} <= codes)

    def test_outside_role_missing(self):
        self.ir['nat']['interface_roles'] = None
        issues = validate_nat_dependencies(self.ir)
        self.assertIn('NAT_OUTSIDE_ROLE_NOT_PROVEN', {x['code'] for x in issues})

    def test_partial_ir_keeps_unknowns(self):
        issues = validate_nat_dependencies({'nat': {'rules': [dict(type='pat',
                                                                   pool_reference='P')]}})
        self.assertEqual(issues[0]['status'], 'REVIEW_REQUIRED')


if __name__ == '__main__':
    unittest.main()
