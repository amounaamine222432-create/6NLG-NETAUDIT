"""Régression CLI -> TTP -> IR -> CIS90 pour le retrait transport VTY."""
import unittest

from audit_engine.cis90_all import evaluate_cis90
from dependencies.management import analyze_management
from normalizer.engine import normalize_captures
from parser.run_ttp import extract


def run_ios(source, partial=True):
    parsed = extract(source, official=False)
    ir = normalize_captures(parsed).model_dump(mode='json')
    audit = evaluate_cis90(ir, partial_config=partial)
    return parsed, ir, audit


def lines(ir):
    return ir['system']['management']['lines']


class TransportNegationTests(unittest.TestCase):
    def test_transport_removed_after_ssh(self):
        parsed, ir, audit = run_ios('line vty 0 4\n transport input ssh\n no transport input\n')
        self.assertEqual(parsed['records'][3]['rule'], 'services_transport_removed')
        self.assertIsNone(lines(ir)[0]['allowed_transports'])
        self.assertIs(lines(ir)[0]['transport_input_removed'], True)
        self.assertEqual({x['cis_id']: x['status'] for x in audit['automated']}['1.2.2'], 'UNKNOWN')

    def test_none_is_different_from_removed(self):
        _, ir, audit = run_ios('line vty 0 4\n transport input none\n')
        self.assertEqual(lines(ir)[0]['allowed_transports'], [])
        self.assertIs(lines(ir)[0]['transport_input_removed'], False)
        self.assertEqual({x['cis_id']: x['status'] for x in audit['automated']}['1.2.2'], 'FAIL')

    def test_reenabled_ssh_after_removed(self):
        _, ir, audit = run_ios('line vty 0 4\n transport input ssh\n no transport input\n transport input ssh\n')
        self.assertEqual(lines(ir)[0]['allowed_transports'], ['ssh'])
        self.assertIs(lines(ir)[0]['transport_input_removed'], False)
        self.assertEqual({x['cis_id']: x['status'] for x in audit['automated']}['1.2.2'], 'UNKNOWN')

    def test_reenabled_ssh_is_pass_when_configuration_is_complete(self):
        _, ir, audit = run_ios('line vty 0 4\n transport input ssh\n no transport input\n transport input ssh\n',
                               partial=False)
        self.assertEqual(lines(ir)[0]['allowed_transports'], ['ssh'])
        self.assertEqual({x['cis_id']: x['status'] for x in audit['automated']}['1.2.2'], 'PASS')

    def test_later_overlapping_vty_block_removes_inherited_transport(self):
        _, ir, audit = run_ios('line vty 0 15\n transport input ssh\nline vty 5 9\n no transport input\n')
        effective = analyze_management(ir, partial_config=True)['effective_vty']
        self.assertEqual(next(x for x in effective if x['number'] == 0)['allowed_transports'], ['ssh'])
        self.assertIsNone(next(x for x in effective if x['number'] == 5)['allowed_transports'])
        self.assertEqual({x['cis_id']: x['status'] for x in audit['automated']}['1.2.2'], 'UNKNOWN')

    def test_reversed_explicit_orders(self):
        _, ir, _ = run_ios('line vty 0 4\n transport input ssh\n transport input telnet\n'
                           'line vty 5 9\n transport input telnet\n transport input ssh\n')
        self.assertEqual(lines(ir)[0]['allowed_transports'], ['telnet'])
        self.assertEqual(lines(ir)[1]['allowed_transports'], ['ssh'])


if __name__ == '__main__':
    unittest.main()
