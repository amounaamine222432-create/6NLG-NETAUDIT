"""Integrity tests for the consolidated CIS90 validation launcher."""
import json
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from scripts.lot7_validation_complete import generate


class CIS90RunnerTests(unittest.TestCase):
    @staticmethod
    def _generate_quietly(*args, **kwargs):
        """Keep expected gate diagnostics out of unittest's standard output."""
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            status = generate(*args, **kwargs)
        return status, output.getvalue()

    def test_report_has_all_ninety_recommendations(self):
        with tempfile.TemporaryDirectory() as path:
            self._generate_quietly(Path(path), run_tests=False)
            report = json.loads((Path(path) / 'CIS90_VALIDATION.json').read_text())
            self.assertEqual(len(report['controls']), 90)
            self.assertEqual(len({x['cis_id'] for x in report['controls']}), 90)

    def test_manual_controls_are_not_automated(self):
        with tempfile.TemporaryDirectory() as path:
            self._generate_quietly(Path(path), run_tests=False)
            report = json.loads((Path(path) / 'CIS90_VALIDATION.json').read_text())
            self.assertEqual(sum(x['status'] == 'MANUAL_REVIEW_REQUIRED'
                                 for x in report['controls']), 3)

    def test_strict_gate_blocks_unproven_coverage(self):
        with tempfile.TemporaryDirectory() as path:
            status, diagnostic = self._generate_quietly(
                Path(path), run_tests=False, require_complete=True
            )
            self.assertEqual(status, 2)
            self.assertIn('LOT7_GATE=BLOCKED', diagnostic)


if __name__ == '__main__':
    unittest.main()
