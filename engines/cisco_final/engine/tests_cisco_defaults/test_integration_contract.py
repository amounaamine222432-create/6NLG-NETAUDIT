import copy
import unittest
from cisco_defaults.integration_contract import verify_interface, prepare_snapshot, validate_outputs, InterfaceContractError
from cisco_defaults.effective_resolver import EffectiveValuesResolver
from audit_engine.cis90_all import evaluate_cis90
from schemas.router_contract_v1 import RouterContractV1

def canonical():
    return RouterContractV1.model_validate({name: ('1.0.0' if name == 'contract_version' else None if name in ('interfaces','interface_aggregations','network_instances') else {}) for name in RouterContractV1.model_fields}).model_dump(mode='json')

class InterfaceTests(unittest.TestCase):
    def setUp(self): self.ir=canonical()
    def test_coverage(self):
        r=verify_interface(self.ir); self.assertEqual((r['automated_controls'],r['manual_controls'],r['resolver_controls']),(87,3,87))
    def test_model_parity(self): self.assertEqual(verify_interface(self.ir),verify_interface(RouterContractV1.model_validate(self.ir)))
    def test_compact_rejected(self):
        with self.assertRaises(InterfaceContractError): prepare_snapshot({'contract_version':'1.0.0','device':{}})
    def test_wrong_version(self):
        self.ir['contract_version']='2.0.0'
        with self.assertRaises(InterfaceContractError): prepare_snapshot(self.ir)
    def test_modes(self):
        for mode in (True,False): self.assertIs(verify_interface(self.ir,partial_config=mode)['partial_config'],mode)
    def test_invalid_mode(self):
        with self.assertRaises(InterfaceContractError): verify_interface(self.ir,partial_config='false')
    def test_no_mutation(self):
        before=copy.deepcopy(self.ir); verify_interface(self.ir); self.assertEqual(before,self.ir)
    def test_no_activation(self):
        r=verify_interface(self.ir); self.assertIs(r['automatic_application'],False); self.assertIs(r['verdict_changes_authorized'],False)
    def test_duplicate_control(self):
        a=evaluate_cis90(self.ir); r=EffectiveValuesResolver().resolve(self.ir); a['automated'].append(a['automated'][0])
        with self.assertRaises(InterfaceContractError): validate_outputs(a,r)
    def test_invalid_verdict(self):
        a=evaluate_cis90(self.ir); r=EffectiveValuesResolver().resolve(self.ir); a['automated'][0]['status']='ALLOW'
        with self.assertRaises(InterfaceContractError): validate_outputs(a,r)
    def test_missing_resolver_control(self):
        a=evaluate_cis90(self.ir); r=EffectiveValuesResolver().resolve(self.ir); r['controls'].pop(next(iter(r['controls'])))
        with self.assertRaises(InterfaceContractError): validate_outputs(a,r)
    def test_activation_rejected(self):
        a=evaluate_cis90(self.ir); r=EffectiveValuesResolver().resolve(self.ir); r['automatic_application']=True
        with self.assertRaises(InterfaceContractError): validate_outputs(a,r)
