"""Final V5.4.2 end-to-end campaign on four synthetic Cisco IOS 15 files.

Run from repository root: PYTHONPATH=. python3 -m unittest
tests_integration.test_cis90_v542_final_campaign -v
"""
from pathlib import Path
import unittest

from audit_engine.cis90_all import evaluate_cis90
from webapp_cis90_v2.app import pipeline


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'CIS90_CAMPAGNE_4_CONFIGS'
SCENARIOS = (
    ('01_R-6NLG-HARDENED.cfg', True),
    ('02_R-6NLG-MIXED.cfg', True),
    ('03_R-6NLG-RISK.cfg', True),
    ('04_R-6NLG-PARTIAL.cfg', False),
)
AUTOMATED = 87
MANUAL = {'3.1.2', '3.2.1', '3.2.2'}


class Cis90V542FinalCampaign(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.outputs = {}
        for filename, complete in SCENARIOS:
            path = FIXTURES / filename
            if not path.is_file():
                raise AssertionError(f'Fixture absente : {path}')
            text = path.read_text(encoding='utf-8')
            parsing, ir = pipeline(text)
            audit = evaluate_cis90(ir, partial_config=not complete)
            cls.outputs[filename] = (parsing, ir, audit)

    def test_01_parser_no_unmatched_or_ambiguity(self):
        for filename, _ in SCENARIOS:
            with self.subTest(filename=filename):
                parsing, _, _ = self.outputs[filename]
                self.assertEqual(parsing['unmatched_count'], 0,
                                 parsing['unmatched_lines'])
                self.assertEqual(parsing['ambiguous_lines'], [])

    def test_02_exact_cis90_coverage_and_manual_separation(self):
        for filename, _ in SCENARIOS:
            with self.subTest(filename=filename):
                _, _, audit = self.outputs[filename]
                findings = audit['automated']
                self.assertEqual(len(findings), AUTOMATED)
                self.assertEqual(len({x['cis_id'] for x in findings}), AUTOMATED)
                self.assertEqual({x['cis_id'] for x in audit['manual']}, MANUAL)
                self.assertTrue(all(x['status'] == 'MANUAL_REVIEW_REQUIRED'
                                    for x in audit['manual']))
                self.assertEqual(sum(audit['counts'].values()), AUTOMATED)

    def test_03_reopened_interfaces_are_merged(self):
        for filename in (SCENARIOS[0][0], SCENARIOS[1][0]):
            with self.subTest(filename=filename):
                _, ir, _ = self.outputs[filename]
                names = [x['name'] for x in ir['interfaces']]
                self.assertEqual(len(names), len(set(names)))
                self.assertEqual(names.count('GigabitEthernet0/1'), 1)

    def test_04_eigrp_ospf_authentication_verdicts(self):
        cases = {
            SCENARIOS[0][0]: {'3.3.1.8': 'PASS', '3.3.1.9': 'PASS', '3.3.2.2': 'PASS'},
            SCENARIOS[1][0]: {'3.3.1.8': 'FAIL', '3.3.1.9': 'PASS', '3.3.2.2': 'FAIL'},
            SCENARIOS[2][0]: {'3.3.1.8': 'FAIL', '3.3.1.9': 'FAIL', '3.3.2.2': 'FAIL'},
        }
        for filename, expected in cases.items():
            by_id = {x['cis_id']: x['status'] for x in self.outputs[filename][2]['automated']}
            for cid, status in expected.items():
                with self.subTest(filename=filename, cis=cid):
                    self.assertEqual(by_id[cid], status)

    def test_05_risk_redacted_passwords_retain_presence_and_format(self):
        parsing, ir, _ = self.outputs[SCENARIOS[2][0]]
        lines = {x['name']: x for x in ir['system']['management']['lines']}
        for name in ('vty 0 4', 'vty 5 15'):
            with self.subTest(name=name):
                self.assertIs(lines[name]['password_configured'], True)
                self.assertEqual(lines[name]['password_format'], '0')
        self.assertTrue(any(x['rule'].startswith('services_line_password')
                            for x in parsing['records']))
        self.assertNotIn('DEMO_VTY_PASSWORD', str(parsing))
        self.assertNotIn('DEMO_VTY_PASSWORD', str(ir))

    def test_06_partial_scope_keeps_unknown_not_false_pass(self):
        _, _, audit = self.outputs[SCENARIOS[3][0]]
        by_id = {x['cis_id']: x['status'] for x in audit['automated']}
        self.assertEqual(audit['configuration_scope'], 'PARTIAL')
        self.assertEqual(by_id['1.2.2'], 'UNKNOWN')
        self.assertEqual(by_id['2.1.1.1.1'], 'PASS')
        self.assertEqual(audit['counts']['FAIL'], 0)


if __name__ == '__main__':
    unittest.main()
