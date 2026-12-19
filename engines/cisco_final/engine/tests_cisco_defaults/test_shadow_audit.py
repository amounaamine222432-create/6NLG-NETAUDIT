import unittest
from copy import deepcopy
import json
from cisco_defaults.shadow_audit import run_shadow_audit
from cisco_defaults.integration_contract import InterfaceContractError
from audit_engine.cis90_all import evaluate_cis90
from schemas.router_contract_v1 import RouterContractV1

def canonical():
    return RouterContractV1.model_validate({n: ('1.0.0' if n=='contract_version' else None if n in ('interfaces','interface_aggregations','network_instances') else {}) for n in RouterContractV1.model_fields}).model_dump(mode='json')

class ShadowTests(unittest.TestCase):
    def setUp(self): self.ir=canonical(); self.r=run_shadow_audit(self.ir)
    def test_coverage(self): self.assertEqual(len({r['cis_id'] for r in self.r['controls']}),87)
    def test_manual(self): self.assertEqual(set(self.r['manual_control_ids']),{'3.1.2','3.2.1','3.2.2'})
    def test_baseline_both_modes(self):
        for mode in (True,False):
            a=evaluate_cis90(self.ir,partial_config=mode)
            r=run_shadow_audit(self.ir,partial_config=mode)
            self.assertEqual({x['cis_id']:x['status'] for x in a['automated']},{x['cis_id']:x['retained_verdict'] for x in r['controls']})
    def test_no_candidate(self): self.assertTrue(all(x['candidate_verdict'] is None for x in self.r['controls']))
    def test_no_activation(self): self.assertFalse(self.r['automatic_application']); self.assertFalse(self.r['verdict_changes_authorized'])
    def test_no_mutation(self):
        before=deepcopy(self.ir); run_shadow_audit(self.ir); self.assertEqual(before,self.ir)
    def test_repeatable(self): self.assertEqual(self.r,run_shadow_audit(self.ir))
    def test_serializable(self): self.assertEqual(self.r,json.loads(json.dumps(self.r)))
    def test_invalid_ir(self):
        with self.assertRaises(InterfaceContractError): run_shadow_audit({})
    def test_invalid_mode(self):
        with self.assertRaises(InterfaceContractError): run_shadow_audit(self.ir,partial_config='false')
    def test_summary(self): self.assertEqual(sum(self.r['summary']['baseline_verdicts'].values()),87); self.assertEqual(self.r['summary']['retained_verdict_changes'],0)
    def test_flags(self):
        for r in self.r['controls']:
            if r['baseline_verdict']=='NOT_APPLICABLE' and r['applicability']!='NOT_APPLICABLE': self.assertIn('REVIEW_BASELINE_NA',r['review_flags'])
