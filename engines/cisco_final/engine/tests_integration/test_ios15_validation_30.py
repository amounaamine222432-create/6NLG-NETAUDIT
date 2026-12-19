import json
from pathlib import Path
import tempfile
import unittest

from scripts.ios15_validation_30 import BASE, generate, specifications


class IOS15SuiteTests(unittest.TestCase):
    def test_30_specifications(self):
        self.assertEqual(30, len(specifications()))

    def test_unique_case_codes(self):
        codes = [s[0] for s in specifications()]
        self.assertEqual(len(codes), len(set(codes)))

    def test_base_exists(self):
        self.assertTrue(BASE.is_file())

    def test_generated_30(self):
        with tempfile.TemporaryDirectory() as temporary:
            dest = Path(temporary) / "configs"
            manifest = generate(dest)
            self.assertEqual(30, len(list(dest.glob("*.cfg"))))
            self.assertEqual(30, len(manifest))

    def test_manifest_no_predicted_verdicts(self):
        with tempfile.TemporaryDirectory() as temporary:
            manifest = generate(Path(temporary) / "configs")
            self.assertTrue(all(x["oracle_status"] == "INTENT_ONLY_NOT_MANUALLY_ANNOTATED" for x in manifest))

    def test_baseline_unchanged_content(self):
        with tempfile.TemporaryDirectory() as temporary:
            dest = Path(temporary) / "configs"
            generate(dest)
            baseline = (dest / "01_BASELINE.cfg").read_text()
            self.assertIn(BASE.read_text(), baseline)

    def test_anchor_injection(self):
        with tempfile.TemporaryDirectory() as temporary:
            dest = Path(temporary) / "configs"
            generate(dest)
            content = (dest / "06_BGP_ROUTE_MAP_MISSING.cfg").read_text()
            self.assertIn("RM-INEXISTANTE", content)
            self.assertIn("router bgp 65000", content)

    def test_manifest_serialized(self):
        with tempfile.TemporaryDirectory() as temporary:
            dest = Path(temporary) / "configs"
            generate(dest)
            payload = json.loads((dest.parent / "manifest.json").read_text())
            self.assertEqual(30, len(payload))


if __name__ == "__main__":
    unittest.main()
