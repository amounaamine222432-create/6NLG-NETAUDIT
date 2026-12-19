"""Integrity checks for the 77-control traceability registry, not CIS verdicts."""
import json
import ast
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class CIS90RemainingRegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.all_rows = json.loads((ROOT / 'lot6_couverture/MATRICE_COUVERTURE_CIS90.json').read_text())
        cls.rows = json.loads((ROOT / 'lot7_couverture/REVUE_RESTANTS_77.json').read_text())

    def test_exactly_77_remaining_without_overlap(self):
        source = (ROOT / 'tests_integration/test_cis90_lot7_evidence.py').read_text()
        module = ast.parse(source)
        declaration = next(node for node in module.body if isinstance(node, ast.Assign)
                           and any(isinstance(t, ast.Name) and t.id == 'CASES' for t in node.targets))
        cases = ast.literal_eval(declaration.value)
        observed = {row['cis_id'] for row in self.rows}
        self.assertEqual(len(observed), 77)
        self.assertFalse(observed.intersection(cases))
        self.assertEqual(observed.union(cases), {row['cis_id'] for row in self.all_rows})

    def test_every_control_has_domain_and_conservative_status(self):
        for row in self.rows:
            with self.subTest(cis=row['cis_id']):
                self.assertTrue(row['domaine'])
                self.assertIn(row['statut'], {
                    'TRACE_STATIQUE_A_CONFIRMER', 'CORRESPONDANCE_INCOMPLETE', 'REVUE_HUMAINE'})
                self.assertFalse(row['preuve_parsing'])
                self.assertFalse(row['preuve_ir'])

    def test_manual_review_not_silently_automated(self):
        manual = [row for row in self.rows if row['type'] == 'Manual']
        self.assertEqual(len(manual), 2)
        self.assertTrue(all(row['statut'] == 'REVUE_HUMAINE' and row['besoin_humain']
                            for row in manual))


if __name__ == '__main__':
    unittest.main()
