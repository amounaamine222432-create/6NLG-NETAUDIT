import copy
import unittest

from benchmark_dependencies.benchmark import cases, evaluate
from dependencies.global_validation import analyze_global


def document(**kwargs):
    return {"contract_version": "1.0.0", **kwargs}


class Phase38Tests(unittest.TestCase):
    def test_contract_guard(self):
        with self.assertRaises(ValueError):
            analyze_global({})

    def test_global_no_cis(self):
        self.assertFalse(analyze_global(document())["cis_verdicts_included"])

    def test_global_six_analyzers(self):
        self.assertEqual(6, analyze_global(document())["summary"]["analyzers"])

    def test_no_mutation(self):
        d = document(nat={"rules": [{"acl_reference": "X"}]})
        prior = copy.deepcopy(d)
        analyze_global(d)
        self.assertEqual(prior, d)

    def test_global_phase_tags(self):
        d = document(nat={"rules": [{"acl_reference": "X"}]})
        findings = analyze_global(d, partial_config=False)["diagnostics"]
        self.assertTrue(any(x["phase"] == "services_avances" for x in findings))

    def test_complete_missing(self):
        d = document(nat={"rules": [{"acl_reference": "X"}]})
        result = analyze_global(d, partial_config=False)
        self.assertIn("MISSING", result["summary"]["unresolved_reference_statuses"])

    def test_partial_unknown(self):
        d = document(nat={"rules": [{"acl_reference": "X"}]})
        result = analyze_global(d, partial_config=True)
        self.assertIn("UNKNOWN", result["summary"]["unresolved_reference_statuses"])

    def test_50_cases(self):
        self.assertEqual(50, len(cases()))

    def test_50_unique_identifiers(self):
        identifiers = [x["id"] for x in cases()]
        self.assertEqual(len(identifiers), len(set(identifiers)))

    def test_benchmark_groups(self):
        self.assertEqual({"CLEAN", "MISSING", "CONFLICT", "DUPLICATE", "PARTIAL"},
                         {x["id"].split("_")[0] for x in cases()})

    def test_benchmark_reproducible(self):
        self.assertEqual(evaluate(), evaluate())

    def test_benchmark_no_mismatches(self):
        self.assertEqual([], evaluate()["mismatches"])

    def test_benchmark_44_labels(self):
        self.assertEqual(44, evaluate()["tp"])

    def test_benchmark_not_realworld_claim(self):
        self.assertTrue(any("Synthetic" in x for x in evaluate()["limitations"]))


if __name__ == "__main__":
    unittest.main()
