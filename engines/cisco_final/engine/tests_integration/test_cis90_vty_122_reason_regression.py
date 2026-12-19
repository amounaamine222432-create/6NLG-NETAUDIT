"""Régression : la justification 1.2.2 cite les plages VTY en défaut."""
import unittest

from audit_engine.cis90_all import _first_family


class VTYReason122Regression(unittest.TestCase):
    def evaluate(self, lines, complete=True):
        doc = {
            'system': {'aaa': {}, 'management': {'lines': lines}, 'snmp': {}},
            'interfaces': [],
        }
        return _first_family(doc, '1.2.2', complete,
                             {'effective_vty': lines})

    def test_fail_identifies_telnet_range(self):
        result = self.evaluate([
            {'name': 'vty 0 4', 'allowed_transports': ['ssh']},
            {'name': 'vty 5 15', 'allowed_transports': ['telnet']},
        ])
        self.assertEqual(result['status'], 'FAIL')
        self.assertIn('vty 5 15', result['reason'])
        self.assertIn('telnet', result['reason'])
        self.assertNotIn('vty 0 4', result['reason'])

    def test_expanded_effective_lines_show_one_named_range(self):
        """Une plage VTY peut produire 11 entrées effectives sans nom."""
        ir_lines = [
            {'name': 'vty 0 4', 'allowed_transports': ['ssh']},
            {'name': 'vty 5 15', 'allowed_transports': ['telnet']},
        ]
        doc = {
            'system': {'aaa': {}, 'management': {'lines': ir_lines}, 'snmp': {}},
            'interfaces': [],
        }
        expanded = ([{'allowed_transports': ['ssh']}] * 5
                    + [{'allowed_transports': ['telnet']}] * 11)
        result = _first_family(doc, '1.2.2', True,
                               {'effective_vty': expanded})
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['reason'].count('vty 5 15'), 1)
        self.assertNotIn('VTY non identifiée', result['reason'])

    def test_pass_remains_pass(self):
        result = self.evaluate([
            {'name': 'vty 0 4', 'allowed_transports': ['ssh']},
            {'name': 'vty 5 15', 'allowed_transports': ['ssh']},
        ])
        self.assertEqual(result['status'], 'PASS')

    def test_unknown_transport_remains_unknown(self):
        result = self.evaluate([
            {'name': 'vty 0 4', 'allowed_transports': None},
        ])
        self.assertEqual(result['status'], 'UNKNOWN')
        self.assertIn('vty 0 4', result['reason'])

    def test_partial_config_remains_unknown(self):
        result = self.evaluate([
            {'name': 'vty 0 4', 'allowed_transports': ['ssh']},
        ], complete=False)
        self.assertEqual(result['status'], 'UNKNOWN')
        self.assertIn('configuration VTY complète', result['evidence_required'])


if __name__ == '__main__':
    unittest.main()
