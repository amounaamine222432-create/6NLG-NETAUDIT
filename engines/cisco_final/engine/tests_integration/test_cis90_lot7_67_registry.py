"""Static guards: a passing test suite must never silently inflate CIS coverage."""
import unittest

from scripts.lot7_validation_67 import REVIEW_REASONS, SPECS


class Lot7CampaignRegistryTests(unittest.TestCase):
    def test_exactly_67_independent_cases(self):
        self.assertEqual(len(SPECS), 67)
        self.assertEqual(len(set(SPECS)), 67)

    def test_each_case_has_two_real_inputs(self):
        for cis, pair in SPECS.items():
            with self.subTest(cis=cis):
                self.assertEqual(len(pair), 2)
                self.assertTrue(all(isinstance(s, str) and s.strip() for s in pair))
                self.assertNotEqual(pair[0], pair[1])

    def test_semantic_gaps_never_pretend_covered(self):
        self.assertEqual(len(REVIEW_REASONS), 13)
        self.assertTrue(set(REVIEW_REASONS).issubset(SPECS))


if __name__ == '__main__':
    unittest.main()
