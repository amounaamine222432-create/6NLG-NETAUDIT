"""Régression RIP: authentification dans le processus et IR non lié."""
import unittest

from parser.run_ttp import extract
from normalizer.engine import normalize_captures
from audit_engine.cis90_all import evaluate_cis90


def statuses(source, partial=False):
    ir = normalize_captures(extract(source, official=False))
    findings = evaluate_cis90(ir, partial_config=partial)['automated']
    return {f['cis_id']: f['status'] for f in findings}


KEY = 'key chain RIP_KEYS\n key 1\n  key-string PLACEHOLDER\n'
RIP = ('router rip\n version 2\n network 10.0.0.0\n'
       'interface GigabitEthernet0/0\n ip rip authentication mode md5\n'
       ' ip rip authentication key-chain RIP_KEYS\n')


class RIPProcessAuthenticationRegression(unittest.TestCase):
    def test_process_attached_valid(self):
        result = statuses(KEY + RIP)
        self.assertEqual(result['3.3.3.4'], 'PASS')
        self.assertEqual(result['3.3.3.5'], 'PASS')

    def test_orphan_interface_fallback(self):
        result = statuses(KEY + 'interface GigabitEthernet0/0\n ip rip authentication mode md5\n ip rip authentication key-chain RIP_KEYS\n')
        self.assertEqual(result['3.3.3.4'], 'PASS')
        self.assertEqual(result['3.3.3.5'], 'PASS')

    def test_missing_key_chain_complete(self):
        self.assertEqual(statuses(RIP)['3.3.3.4'], 'FAIL')

    def test_missing_key_chain_partial(self):
        # A named reference missing from a partial extraction is not proof of absence.
        self.assertEqual(statuses(RIP, partial=True)['3.3.3.4'], 'UNKNOWN')

    def test_explicit_mode_removal(self):
        config = KEY + RIP.replace('ip rip authentication mode md5', 'no ip rip authentication mode md5')
        self.assertEqual(statuses(config)['3.3.3.5'], 'FAIL')

    def test_unknown_when_no_rip_evidence_in_partial(self):
        result = statuses('hostname PARTIAL\n', partial=True)
        self.assertEqual(result['3.3.3.4'], 'UNKNOWN')
        self.assertEqual(result['3.3.3.5'], 'UNKNOWN')
