"""Régression documentaire UNKNOWN, sans oracle opérationnel inventé.

Exécuter dans le dépôt complet 6NLG depuis sa racine.
"""
from pathlib import Path
import unittest

from audit_engine.cis90_all import evaluate_cis90
from webapp_cis90_v2.app import pipeline


ROOT = Path(__file__).resolve().parents[1]
MIXED = ROOT / 'CIS90_CAMPAGNE_4_CONFIGS' / '02_R-6NLG-MIXED.cfg'
PARTIAL = ROOT / 'CIS90_CAMPAGNE_4_CONFIGS' / '04_R-6NLG-PARTIAL.cfg'
TARGETS = {'1.1.5', '1.2.3', '1.2.6', '1.2.8', '1.2.11',
           '1.5.1', '2.1.1.1.3', '2.4.4', '3.1.4'}


class StaticUnknownExplanations(unittest.TestCase):
    def test_mixed_unknowns_are_explicit_not_invented(self):
        _, ir = pipeline(MIXED.read_text(encoding='utf-8'))
        audit = evaluate_cis90(ir, partial_config=False)
        self.assertEqual(len(audit['automated']), 87)
        self.assertEqual(len(audit['manual']), 3)
        by_id = {x['cis_id']: x for x in audit['automated']}
        for cid in TARGETS:
            with self.subTest(cid=cid):
                item = by_id[cid]
                self.assertEqual(item['status'], 'UNKNOWN')
                self.assertTrue(item['static_limitation'])
                self.assertTrue(item['missing_information'])
                self.assertTrue(item['static_only'])
        # Les neuf règles ciblées doivent rester UNKNOWN sans preuve externe.
        # D'autres contrôles peuvent aussi être UNKNOWN selon la configuration
        # effectivement utilisée : ne jamais figer le total global à neuf.
        self.assertGreaterEqual(audit['counts']['UNKNOWN'], len(TARGETS))
        self.assertEqual(
            audit['counts']['UNKNOWN'],
            sum(x['status'] == 'UNKNOWN' for x in audit['automated']))

    def test_partial_does_not_assume_complete(self):
        _, ir = pipeline(PARTIAL.read_text(encoding='utf-8'))
        audit = evaluate_cis90(ir, partial_config=True)
        self.assertEqual(audit['configuration_scope'], 'PARTIAL')
        self.assertEqual(len(audit['automated']), 87)
        self.assertFalse(audit['complete_config'])
        self.assertFalse(audit['scope_basis'] == 'verified_complete')


if __name__ == '__main__':
    unittest.main()
