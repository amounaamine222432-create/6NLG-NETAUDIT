"""Garantit que la validation sémantique détecte les écarts réels."""
import unittest
from scripts.cis90_validation_semantique_1000 import aggregate, expected_for


class SemanticReportingTests(unittest.TestCase):
    def test_oracle_positive_and_risk(self):
        self.assertEqual(expected_for('SSH', 'secure'), {'2.1.1.2': 'PASS'})
        self.assertEqual(expected_for('SSH', 'risk'), {'2.1.1.2': 'FAIL'})
        self.assertEqual(expected_for('BGP', 'risk'), {})

    def test_detects_mismatch_with_explicit_path(self):
        case = {'file': 'demo.cfg', 'family': 'SSH', 'variant': 'risk',
                'findings': [{'cis_id': '2.1.1.2', 'status': 'PASS',
                              'ir_paths': ['system.management.ssh.version']}]}
        report, rows = aggregate([case])
        self.assertEqual(report['oracle_assertions'], 1)
        self.assertEqual(len(report['oracle_mismatches']), 1)
        self.assertEqual(rows[0]['matched'], 'false')

    def test_unknown_does_not_pass_oracle(self):
        case = {'file': 'demo.cfg', 'family': 'AAA', 'variant': 'secure',
                'findings': [{'cis_id': '1.1.1', 'status': 'UNKNOWN', 'ir_paths': []}]}
        report, _ = aggregate([case])
        self.assertEqual(len(report['oracle_mismatches']), 1)

    def test_no_oracle_is_not_fake_success(self):
        case = {'file': 'demo.cfg', 'family': 'BGP', 'variant': 'partial',
                'findings': [{'cis_id': '3.3.4.1', 'status': 'UNKNOWN', 'ir_paths': []}]}
        report, rows = aggregate([case])
        self.assertEqual(report['oracle_assertions'], 0)
        self.assertEqual(rows[0]['matched'], '')

    def test_pipeline_errors_reported(self):
        report, rows = aggregate([{'file': 'bad.cfg', 'error': 'SchemaError'}])
        self.assertEqual(len(report['pipeline_errors']), 1)
        self.assertFalse(rows)


if __name__ == '__main__':
    unittest.main()
