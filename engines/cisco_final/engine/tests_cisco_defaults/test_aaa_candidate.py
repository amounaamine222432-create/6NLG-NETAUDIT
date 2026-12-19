import unittest
from copy import deepcopy
from schemas.router_contract_v1 import RouterContractV1
from cisco_defaults.aaa_candidate import evaluate_aaa_candidates
from audit_engine.cis90_all import evaluate_cis90

def canonical():
    return RouterContractV1.model_validate({n: ('1.0.0' if n=='contract_version' else None if n in ('interfaces','interface_aggregations','network_instances') else {}) for n in RouterContractV1.model_fields}).model_dump(mode='json')

class AAACandidateTests(unittest.TestCase):
    def setUp(self): self.ir=canonical()
    def run_rows(self, **kw): return {r['cis_id']:r for r in evaluate_aaa_candidates(self.ir,**kw)['controls']}
    def test_count(self): self.assertEqual(len(self.run_rows()),11)
    def test_missing_partial(self): self.assertTrue(all(r['candidate_verdict']=='UNKNOWN' for r in self.run_rows().values()))
    def test_missing_complete(self): self.assertEqual(self.run_rows(partial_config=False)['1.1.1']['candidate_verdict'],'UNKNOWN')
    def test_enabled(self):
        self.ir['system']['aaa']['enabled']=True
        self.assertEqual(self.run_rows()['1.1.1']['candidate_verdict'],'PASS')
    def test_disabled(self):
        self.ir['system']['aaa']['enabled']=False
        self.assertEqual(self.run_rows()['1.1.1']['candidate_verdict'],'FAIL')
    def test_disabled_accounting(self):
        self.ir['system']['aaa']['enabled']=False
        self.assertTrue(all(self.run_rows()[f'1.1.{i}']['candidate_verdict']=='FAIL' for i in range(7,12)))
    def test_tty_no_approval(self): self.assertEqual(self.run_rows(verified_scope={'tty':False})['1.1.5']['candidate_verdict'],'UNKNOWN')
    def test_tty_approved(self): self.assertEqual(self.run_rows(verified_scope={'tty':False},approved_exceptions=['1.1.5'])['1.1.5']['candidate_verdict'],'NOT_APPLICABLE')
    def test_no_mutation(self):
        before=deepcopy(self.ir); self.run_rows(); self.assertEqual(before,self.ir)
    def test_baseline_retained(self):
        old={r['cis_id']:r['status'] for r in evaluate_cis90(self.ir)['automated']}
        self.assertTrue(all(r['retained_verdict']==old[k] for k,r in self.run_rows().items()))
    def test_no_activation(self): self.assertFalse(evaluate_aaa_candidates(self.ir)['verdict_changes_authorized'])
    def test_invalid_mode(self):
        with self.assertRaises(ValueError): self.run_rows(partial_config='false')
