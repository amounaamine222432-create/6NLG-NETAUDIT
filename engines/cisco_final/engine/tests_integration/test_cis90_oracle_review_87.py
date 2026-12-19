"""Préserve la traçabilité et refuse les faux oracles validés."""
import json
from pathlib import Path
import unittest

from scripts.cis90_audit_oracles_87 import assess

ROOT = Path(__file__).resolve().parents[1]


class OracleReviewTests(unittest.TestCase):
    def setUp(self):
        self.spec = json.loads((ROOT / 'cis90_etape1_referentiel' /
                                'CIS90_87_FORMALISATION_COMPLETE.json').read_text())
        self.cases = json.loads((ROOT / 'cis90_etape5_scenarios' /
                                 'CIS90_348_SCENARIOS.json').read_text())
        self.runtime = {'by_control': {x['cis_id']: {'UNKNOWN': 1000}
                                      for x in self.spec['automated_controls']}}

    def test_all_controls_and_scenarios(self):
        result = assess(self.spec, self.cases, self.runtime)
        self.assertEqual(result['reference_controls'], 87)
        self.assertEqual(result['scenario_specs'], 348)
        self.assertEqual(len(result['always_unknown']), 87)

    def test_not_falsely_approved(self):
        result = assess(self.spec, self.cases, self.runtime)
        self.assertEqual(result['independently_approved_controls'], 0)
        self.assertTrue(all(not x['approved_semantic_oracle'] for x in result['controls'].values()))

    def test_manual_separated(self):
        result = assess(self.spec, self.cases, self.runtime)
        self.assertEqual(len(result['manual_excluded']), 3)
        self.assertFalse(set(result['manual_excluded']) & set(result['controls']))

    def test_reject_incomplete_runtime(self):
        self.runtime['by_control'].pop('1.1.1')
        with self.assertRaises(ValueError):
            assess(self.spec, self.cases, self.runtime)


if __name__ == '__main__':
    unittest.main()
