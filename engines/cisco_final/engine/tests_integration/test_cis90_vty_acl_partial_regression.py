"""Contrôle 1.2.5 : les ACL VTY absentes d'un extrait restent UNKNOWN."""
import unittest

from parser.run_ttp import extract
from normalizer.engine import normalize_captures
from audit_engine.cis90_all import evaluate_cis90


def check(config, partial):
    model = normalize_captures(extract(config, official=False))
    return next(row['status'] for row in evaluate_cis90(model, partial_config=partial)['automated']
                if row['cis_id'] == '1.2.5')


ACL = 'ip access-list standard MGMT\n permit 192.0.2.0 0.0.0.255\n'


class VTYAclPartialRegression(unittest.TestCase):
    def test_resolved_acl_passes_in_both_modes(self):
        source = ACL + 'line vty 0 4\n access-class MGMT in\n'
        self.assertEqual(check(source, True), 'PASS')
        self.assertEqual(check(source, False), 'PASS')

    def test_not_configured_partial_is_unknown(self):
        source = 'line vty 0 4\n transport input ssh\n'
        self.assertEqual(check(source, True), 'UNKNOWN')
        self.assertEqual(check(source, False), 'FAIL')

    def test_missing_reference_partial_is_unknown(self):
        source = 'line vty 0 4\n access-class GHOST in\n'
        self.assertEqual(check(source, True), 'UNKNOWN')
        self.assertEqual(check(source, False), 'FAIL')

    def test_overlapping_vty_missing_acl(self):
        source = ACL + ('line vty 0 4\n access-class MGMT in\n'
                        'line vty 2 3\n access-class GHOST in\n')
        self.assertEqual(check(source, True), 'UNKNOWN')
        self.assertEqual(check(source, False), 'FAIL')

    def test_no_vty_observed(self):
        self.assertEqual(check('hostname FRAGMENT\n', True), 'UNKNOWN')
        self.assertEqual(check('hostname FULL\n', False), 'FAIL')


if __name__ == '__main__':
    unittest.main()
