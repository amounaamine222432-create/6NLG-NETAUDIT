"""Lot 7 diagnostic closure — checks integrity, not CIS conformance."""
import json
import unittest
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class Lot7FinalReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = json.loads((ROOT / 'lot7_couverture/MATRICE_FINALE_LOT7_CIS90.json').read_text())

    def test_all_ninety_identifiers_are_unique(self):
        identifiers = [r['cis_id'] for r in self.rows]
        self.assertEqual(len(identifiers), 90)
        self.assertEqual(len(set(identifiers)), 90)

    def test_thirteen_observed_and_seventy_seven_pending(self):
        counts = Counter(r['statut_preuve_lot7'] for r in self.rows)
        self.assertEqual(counts['OBSERVATION_IR_3_SCENARIOS'], 13)
        self.assertEqual(sum(v for k, v in counts.items() if k != 'OBSERVATION_IR_3_SCENARIOS'), 77)

    def test_manual_checks_remain_manual(self):
        self.assertEqual(sum(r['type'] == 'Manual' for r in self.rows), 3)
        self.assertTrue(all(not r['conformite_cis_evaluee'] for r in self.rows))

    def test_no_unjustified_full_coverage(self):
        self.assertTrue(all(not r['couverture_semantique_complete_prouvee'] for r in self.rows))
        self.assertTrue(all(r['donnees_necessaires_lot8'] for r in self.rows))


if __name__ == '__main__':
    unittest.main()
