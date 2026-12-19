"""Régression des contrôles CIS90 console, AUX et BGP."""
import unittest
from parser.run_ttp import extract
from normalizer.engine import normalize_captures
from audit_engine.cis90_all import evaluate_cis90


def status(source, cid, partial=False):
    ir = normalize_captures(extract(source, official=False))
    return next(f['status'] for f in evaluate_cis90(ir, partial_config=partial)['automated']
                if f['cis_id'] == cid)


class FinalThreeRegressions(unittest.TestCase):
    def test_con_abbreviation_and_timeout(self):
        self.assertEqual(status('line con 0\n exec-timeout 5 0\n', '1.2.7'), 'PASS')
        self.assertEqual(status('line con 0\n exec-timeout 20 0\n', '1.2.7'), 'FAIL')

    def test_console_long_name(self):
        self.assertEqual(status('line console 0\n exec-timeout 5 0\n', '1.2.7'), 'PASS')

    def test_aux_explicit_none_and_telnet(self):
        self.assertEqual(status('line aux 0\n transport input none\n', '1.2.11'), 'PASS')
        self.assertEqual(status('line aux 0\n transport input telnet\n', '1.2.11'), 'FAIL')

    def test_aux_removed_is_not_none(self):
        self.assertEqual(status('line aux 0\n no transport input\n', '1.2.11', partial=True), 'UNKNOWN')

    def test_bgp_no_password_complete_vs_partial(self):
        bgp = 'router bgp 65001\n neighbor 192.0.2.40 remote-as 65002\n'
        self.assertEqual(status(bgp, '3.3.4.1'), 'FAIL')
        self.assertEqual(status(bgp, '3.3.4.1', partial=True), 'UNKNOWN')

    def test_bgp_failure_names_neighbor_without_disclosing_secret(self):
        bgp = 'router bgp 65001\n neighbor 192.0.2.40 remote-as 65002\n'
        ir = normalize_captures(extract(bgp, official=False))
        audit = evaluate_cis90(ir, partial_config=False)
        result = next(f for f in audit['automated'] if f['cis_id'] == '3.3.4.1')
        self.assertEqual(result['status'], 'FAIL')
        self.assertIn('192.0.2.40', result['reason'])
        self.assertIn('mot de passe', result['reason'])

    def test_bgp_direct_password(self):
        bgp = ('router bgp 65001\n neighbor 192.0.2.40 remote-as 65002\n'
               ' neighbor 192.0.2.40 password 7 PLACEHOLDER\n')
        self.assertEqual(status(bgp, '3.3.4.1'), 'PASS')


if __name__ == '__main__':
    unittest.main()
