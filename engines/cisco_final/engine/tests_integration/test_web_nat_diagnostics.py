"""NAT diagnostics remain separate from CIS90 and trace back to TTP lines."""
import unittest

from webapp_cis90_v2.nat_report import nat_findings


class NATWebDiagnosticsTests(unittest.TestCase):
    def test_four_anomalies_have_source_lines(self):
        ir = {
            'nat': {
                'pools': [{'name': 'POOL-OK'}, {'name': 'POOL-UNUSED'}],
                'rules': [
                    {'type': 'pat', 'acl_reference': 'ACL-MISSING', 'egress_interface': 'Gi0/1'},
                    {'type': 'pat', 'pool_reference': 'POOL-MISSING'},
                    {'type': 'pat', 'acl_reference': 'ACL-OK', 'egress_interface': 'Gi0/99'},
                    {'type': 'dynamic', 'pool_reference': 'POOL-OK'},
                ],
                'interface_roles': [{'interface_name': 'Gi0/1', 'role': 'outside'}],
            },
            'interfaces': [{'name': 'Gi0/1'}],
            'security': {'acls': [{'name': 'ACL-OK'}]},
        }
        parsing = {'records': [
            {'line': 10, 'rule': 'services_nat_pat_acl_interface',
             'values': {'acl': 'ACL-MISSING', 'interface': 'Gi0/1'}},
            {'line': 20, 'rule': 'services_nat_pat_acl_pool',
             'values': {'pool': 'POOL-MISSING'}},
            {'line': 30, 'rule': 'services_nat_pat_acl_interface',
             'values': {'acl': 'ACL-OK', 'interface': 'Gi0/99'}},
            {'line': 40, 'rule': 'services_nat_pool',
             'values': {'name': 'POOL-UNUSED'}},
        ]}
        findings = nat_findings(ir, parsing)
        self.assertEqual({f['code'] for f in findings}, {
            'UNRESOLVED_ACL', 'UNRESOLVED_POOL',
            'UNRESOLVED_INTERFACE', 'UNUSED_NAT_POOL'})
        self.assertEqual({f['line'] for f in findings}, {10, 20, 30, 40})
        self.assertTrue(all(f['status'] == 'REVIEW_REQUIRED' for f in findings))


if __name__ == '__main__':
    unittest.main()
