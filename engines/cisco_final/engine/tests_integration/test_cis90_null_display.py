"""Les null sont masqués dans la vue, jamais dans le contrat d'évaluation."""
import unittest
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

from parser.run_ttp import extract
from normalizer.engine import normalize_captures

spec = spec_from_file_location('cis90_display', Path(__file__).resolve().parents[1] /
                               'webapp_cis90_v2/display.py')
display = module_from_spec(spec)
spec.loader.exec_module(display)
compact_display = display.compact_display


class NullDisplayTests(unittest.TestCase):
    def test_recursive_null_filter_preserves_false_zero_and_empty(self):
        payload = {'missing': None, 'active': False, 'count': 0,
                   'empty': '', 'items': [None, {'unknown': None, 'enabled': False}],
                   'list': []}
        self.assertEqual(compact_display(payload), {
            'active': False, 'count': 0, 'empty': '',
            'items': [{'enabled': False}], 'list': []})
        self.assertIsNone(payload['missing'])

    def test_pipeline_keeps_raw_unknowns_for_audit(self):
        parsed = extract('hostname R-CIS90-DISPLAY\nno snmp-server\n', official=False)
        ir = normalize_captures(parsed).model_dump(mode='json')
        self.assertGreater(len(parsed['records']), 0)
        self.assertIn('system', ir)
        self.assertIn('snmp', ir['system'])
        compact = compact_display(ir)

        def no_null(value):
            if isinstance(value, dict):
                return all(no_null(v) for v in value.values())
            if isinstance(value, list):
                return all(no_null(v) for v in value)
            return value is not None

        self.assertTrue(no_null(compact))


if __name__ == '__main__':
    unittest.main()
