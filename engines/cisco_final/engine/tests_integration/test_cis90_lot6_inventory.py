"""Inventaire CIS90 : garde-fous statiques, sans verdict du moteur d'audit."""
import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / 'lot6_couverture/MATRICE_COUVERTURE_CIS90.json'


class Lot6InventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = json.loads(MATRIX.read_text(encoding='utf-8'))

    def test_ninety_unique_controls(self):
        ids = [r['cis_id'] for r in self.rows]
        self.assertEqual(len(ids), 90)
        self.assertEqual(len(set(ids)), 90)

    def test_three_manual_controls(self):
        self.assertEqual(sum(r['type'] == 'Manual' for r in self.rows), 3)
        self.assertTrue(all(r['statut_preuve'] == 'REVUE_HUMAINE_REQUISE'
                            for r in self.rows if r['type'] == 'Manual'))

    def test_no_unproven_full_coverage(self):
        self.assertFalse(any(r['statut_preuve'] == 'COUVERT' for r in self.rows))
        self.assertTrue(all(not r['test_cis_positif'] and not r['test_cis_negatif']
                            and not r['test_cis_partiel'] for r in self.rows))

    def test_lot4_and_lot5_corrections_tracked(self):
        ids = {r['cis_id']: r for r in self.rows}
        self.assertEqual(ids['3.1.4']['lot_correction'], 4)
        self.assertEqual(ids['3.2.2']['lot_correction'], 5)


if __name__ == '__main__':
    unittest.main()
