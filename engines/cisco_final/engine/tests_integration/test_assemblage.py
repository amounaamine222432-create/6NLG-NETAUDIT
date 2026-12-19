"""Smoke tests independent of optional Cisco/Flask runtime dependencies."""

import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class FusionStructureTests(unittest.TestCase):
    def test_teammate_pipeline_is_kept(self):
        for relative in ("cli.py", "parser/run_ttp.py", "normalizer/engine.py",
                         "schemas/router_contract_v1.py"):
            with self.subTest(file=relative):
                self.assertTrue((ROOT / relative).is_file())

    def test_cis_flask_and_benchmarks_are_kept(self):
        for relative in ("audit_engine/cis15_engine.py", "webapp_cis_flask/app.py",
                         "benchmarks/rules/cisco_ios/cis_ios15_v4.1.1_phase5_lab.json",
                         "benchmark_audit_cis_117", "benchmark_50_6nlg"):
            with self.subTest(file=relative):
                self.assertTrue((ROOT / relative).exists())

    def test_cis_catalogue_is_currently_limited(self):
        catalogue = json.loads((ROOT / "benchmarks/rules/cisco_ios/"
                                "cis_ios15_v4.1.1_phase5_lab.json").read_text())
        self.assertEqual(len(catalogue["rules"]), 39)

    def test_teammate_fixture_contract(self):
        fixture = json.loads((ROOT / "Test/01_IOS15_EDGE_MULTIPROTOCOL_adapte.json").read_text())
        self.assertEqual(fixture["contract_version"], "1.0.0")
        self.assertIn("system", fixture)
        self.assertIn("routing", fixture)


if __name__ == "__main__":
    unittest.main()
