"""Lot 1: extraction et normalisation AAA / SSH / lignes administratives.

Tests de contrat IR; aucun verdict de conformité CIS n'est calculé ici.
"""
import unittest

from parser.run_ttp import extract
from normalizer.engine import normalize_captures


def normalized(source):
    captures = extract(source, official=False)
    return captures, normalize_captures(captures).model_dump(mode='json')


class CIS90Lot1Tests(unittest.TestCase):
    def test_accounting_connection_network_and_none(self):
        captures, ir = normalized(
            'aaa accounting connection default start-stop group tacacs+\n'
            'aaa accounting network NET stop-only group radius\n'
            'aaa accounting network DISABLED none\n'
        )
        self.assertEqual({r['rule'] for r in captures['records'].values()}, {
            'admin_accounting_connection', 'admin_accounting_network',
            'admin_accounting_network_none'})
        entries = {x['name']: x for x in ir['system']['aaa']['accounting_method_lists']}
        self.assertEqual(entries['default']['service'], 'connection')
        self.assertEqual(entries['default']['accounting_mode'], 'start-stop')
        self.assertEqual(entries['default']['methods'][0]['group_protocol'], 'tacacs')
        self.assertEqual(entries['NET']['service'], 'network')
        self.assertEqual(entries['NET']['methods'][0]['group_protocol'], 'radius')
        self.assertEqual(entries['DISABLED']['accounting_mode'], 'none')

    def test_aux_exec_negation_and_redefinition(self):
        captures, ir = normalized('line aux 0\n no exec\n exec\n no exec\n')
        self.assertEqual([captures['records'][n]['rule'] for n in (2, 3, 4)], [
            'admin_line_exec_off', 'admin_line_exec_on', 'admin_line_exec_off'])
        self.assertIs(ir['system']['management']['lines'][0]['exec_enabled'], False)

    def test_ssh_rsa_modulus_and_timeout_variants(self):
        captures, ir = normalized(
            'crypto key generate rsa modulus 1024\n'
            'crypto key generate rsa general-keys modulus 2048\n'
            'ip ssh time-out 20\n'
            'ip ssh timeout 60\n'
        )
        self.assertEqual(len(captures['records']), 4)
        ssh = ir['system']['management']['ssh']
        self.assertEqual(ssh['rsa_modulus_bits'], 2048)
        self.assertEqual(ssh['timeout_seconds'], 60)

    def test_no_synthetic_rsa_size(self):
        _, ir = normalized('ip ssh version 2\n')
        self.assertIsNone(ir['system']['management']['ssh']['rsa_modulus_bits'])


if __name__ == '__main__':
    unittest.main()
