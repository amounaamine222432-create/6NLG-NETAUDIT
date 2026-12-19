"""Couverture structurelle et tests de décisions du moteur CIS90 unifié."""
import json
from copy import deepcopy
from pathlib import Path
import unittest

from audit_engine.cis90_all import evaluate_cis90
from schemas.router_contract_v1 import RouterContractV1


def base():
    minimal = {name: ('1.0.0' if name == 'contract_version' else
                      None if name in ('interfaces', 'interface_aggregations', 'network_instances') else {})
               for name in RouterContractV1.model_fields}
    return RouterContractV1.model_validate(minimal).model_dump(mode='json')


def findings(ir, partial=True):
    return {f['cis_id']: f for f in evaluate_cis90(ir, partial_config=partial)['automated']}


class CIS90UnifiedEngineTests(unittest.TestCase):
    def test_all_87_match_formalization(self):
        repo = Path(__file__).resolve().parents[1]
        catalog = json.loads((repo / 'cis90_etape1_referentiel' /
                              'CIS90_87_FORMALISATION_COMPLETE.json').read_text(encoding='utf-8'))
        expected = {x['cis_id'] for x in catalog['automated_controls']}
        result = evaluate_cis90(base())
        self.assertEqual({x['cis_id'] for x in result['automated']}, expected)
        self.assertEqual({x['cis_id'] for x in result['manual']}, {'3.1.2', '3.2.1', '3.2.2'})

    def test_unknown_when_no_evidence(self):
        result = evaluate_cis90(base())
        self.assertEqual(result['counts']['PASS'], 0)
        self.assertEqual(result['counts']['UNKNOWN'], 87)

    def test_not_mutating_input(self):
        ir = base()
        previous = deepcopy(ir)
        evaluate_cis90(ir)
        self.assertEqual(ir, previous)

    def test_source_routing_opposites(self):
        ir = base()
        ir['system']['ip_services']['source_routing'] = False
        self.assertEqual(findings(ir)['3.1.1']['status'], 'PASS')
        ir['system']['ip_services']['source_routing'] = True
        self.assertEqual(findings(ir)['3.1.1']['status'], 'FAIL')

    def test_ssh_version_explicit_and_removed(self):
        ir = base()
        ir['system']['management']['ssh']['version'] = 2
        self.assertEqual(findings(ir)['2.1.1.2']['status'], 'PASS')
        ir['system']['management']['ssh']['version'] = 1
        self.assertEqual(findings(ir)['2.1.1.2']['status'], 'FAIL')

    def test_enable_secret_flag(self):
        ir = base()
        ir['system']['aaa']['enable_secret_configured'] = True
        self.assertEqual(findings(ir)['1.4.1']['status'], 'PASS')
        ir['system']['aaa']['enable_secret_configured'] = False
        self.assertEqual(findings(ir)['1.4.1']['status'], 'FAIL')

    def test_log_and_ntp_flags(self):
        ir = base()
        ir['system']['logging']['enabled'] = True
        ir['system']['ntp']['authentication_enabled'] = True
        f = findings(ir)
        self.assertEqual(f['2.2.1']['status'], 'PASS')
        self.assertEqual(f['2.3.1.1']['status'], 'PASS')

    def test_no_plaintext_secrets_in_verdicts(self):
        ir = base()
        ir['routing']['key_chains'] = [{'name': 'chain', 'keys': [{'identifier': 1,
            'secret_configured': True}]}]
        payload = json.dumps(evaluate_cis90(ir))
        self.assertNotIn('password_value', payload)
        self.assertNotIn('secret_value', payload)


if __name__ == '__main__':
    unittest.main()
