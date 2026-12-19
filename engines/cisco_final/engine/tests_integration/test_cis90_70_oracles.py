"""Teste les assertions ciblées indépendamment de TTP."""
import unittest

from scripts.cis90_test_70_chain import check_oracle, EXPECTED


class TargetedOracleTests(unittest.TestCase):
    def test_all_declared_positive_and_contrary(self):
        for family, (cid, positive, contrary) in EXPECTED.items():
            for variant, expected in [('positive', positive), ('contrary', contrary)]:
                with self.subTest(family=family, variant=variant):
                    sample = {'family': family, 'scenario': variant}
                    match = check_oracle(sample, {cid: {'status': expected}})
                    self.assertEqual(match['status'], 'MATCH')
                    self.assertEqual(match['checks'][0]['cis_id'], cid)

    def test_mismatch_not_silently_accepted(self):
        sample = {'family': 'SSH', 'scenario': 'contrary'}
        result = check_oracle(sample, {'2.1.1.2': {'status': 'PASS'}})
        self.assertEqual(result['status'], 'MISMATCH')

    def test_no_false_oracle_for_other_families(self):
        result = check_oracle({'family': 'BGP', 'scenario': 'positive'}, {})
        self.assertEqual(result['status'], 'NOT_SPECIFIED')


if __name__ == '__main__':
    unittest.main()
