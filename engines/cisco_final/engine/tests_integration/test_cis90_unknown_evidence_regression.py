"""Regression tests: syslog buffered, SSH conflicts, actionable UNKNOWNs."""
import unittest

from audit_engine.cis90_all import _second_family, evaluate_cis90


def second(cid, *, ssh=None, logging=None, evidence=None):
    doc = {'system': {
        'management': {'ssh': ssh or {}},
        'logging': logging or {}, 'ip_services': {}, 'identity': {},
    }}
    return _second_family(doc, cid, True, evidence)


class CIS90UnknownEvidenceRegression(unittest.TestCase):
    def test_buffered_logging_pass_fail_unknown(self):
        for state, fields, expected in (
            ('configured', {'buffered_enabled': True, 'buffer_size_bytes': 16384}, 'PASS'),
            ('disabled', {'buffered_enabled': False}, 'FAIL'),
            ('implicit size', {'buffered_enabled': True, 'buffer_size_bytes': None}, 'UNKNOWN'),
            ('absent', {}, 'UNKNOWN'),
        ):
            with self.subTest(state=state):
                finding = second('2.2.2', logging=fields)
                self.assertEqual(finding['status'], expected)
                self.assertTrue(finding['reason'])

    def test_ssh_conflict_requires_reconciliation(self):
        for cid, field, config_value, observed in (
            ('2.1.1.1.4', 'timeout_seconds', 30,
             'Authentication timeout: 60 secs; Authentication retries: 3'),
            ('2.1.1.1.5', 'authentication_retries', 2,
             'Authentication timeout: 30 secs; Authentication retries: 3'),
        ):
            with self.subTest(cid=cid):
                result = second(cid, ssh={field: config_value},
                                evidence={'show_ip_ssh': observed})
                self.assertEqual(result['status'], 'UNKNOWN')
                self.assertEqual(result.get('evidence_origin'), 'CONFLICT')
                self.assertIn('reconcile show ip ssh', result.get('evidence_required', ''))

    def test_matching_ssh_evidence_is_accepted(self):
        evidence = {'show_ip_ssh':
                    'Authentication timeout: 60 secs; Authentication retries: 3'}
        for cid, field, value in (
            ('2.1.1.1.4', 'timeout_seconds', 60),
            ('2.1.1.1.5', 'authentication_retries', 3),
        ):
            with self.subTest(cid=cid):
                result = second(cid, ssh={field: value}, evidence=evidence)
                self.assertEqual(result['status'], 'PASS')
                self.assertEqual(result.get('evidence_origin'), 'OPERATIONAL')

    def test_every_unknown_has_reason_and_required_evidence(self):
        from normalizer.engine import normalize_captures
        from parser.run_ttp import extract
        ir = normalize_captures(extract('hostname R1\n', official=False))
        report = evaluate_cis90(ir, partial_config=True)
        unknown = [r for r in report['automated'] if r['status'] == 'UNKNOWN']
        self.assertTrue(unknown)
        for item in unknown:
            with self.subTest(cid=item['cis_id']):
                self.assertTrue(str(item.get('reason') or '').strip())
                self.assertTrue(str(item.get('evidence_required') or '').strip())
                self.assertTrue(str(item.get('missing_information') or '').strip())


if __name__ == '__main__':
    unittest.main()
