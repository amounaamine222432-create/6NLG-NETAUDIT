import unittest,json
from copy import deepcopy
from tests_cisco_defaults.test_aaa_candidate import canonical
from cisco_defaults.verdict_guard import evaluate_guarded_candidates
from audit_engine.cis90_all import evaluate_cis90
class GuardTests(unittest.TestCase):
    def setUp(self): self.ir=canonical(); self.s=self.ir['system']
    def report(self,**kw): return evaluate_guarded_candidates(self.ir,**kw)
    def row(self,cid,**kw): return next(r for r in self.report(**kw)['controls'] if r['cis_id']==cid)
    def test_coverage(self): self.assertEqual(len({r['cis_id'] for r in self.report()['controls']}),87)
    def test_no_activation(self): self.assertFalse(self.report()['verdict_changes_authorized']); self.assertFalse(self.report()['automatic_application'])
    def test_immutability(self): old=deepcopy(self.ir); json.dumps(self.report()); self.assertEqual(old,self.ir)
    def test_baseline(self):
        old={r['cis_id']:r['status'] for r in evaluate_cis90(self.ir,partial_config=False)['automated']}; self.assertTrue(all(r['retained_verdict']==old[r['cis_id']] for r in self.report(partial_config=False)['controls']))
    def test_pass_explicit(self): self.s['aaa']['enabled']=True; self.assertEqual(self.row('1.1.1')['candidate_verdict'],'PASS')
    def test_fail_explicit(self): self.s['management']['ssh']['timeout_seconds']=120; self.assertEqual(self.row('2.1.1.1.4')['candidate_verdict'],'FAIL')
    def test_unknown_reason(self): self.assertTrue(self.row('2.1.1.1.4')['guard_blockers'])
    def test_na_unapproved(self): self.assertEqual(self.row('1.2.6',verified_scope={'aux':False})['candidate_verdict'],'UNKNOWN')
    def test_na_approved(self): self.assertEqual(self.row('1.2.6',verified_scope={'aux':False},approved_exceptions=['1.2.6'])['candidate_verdict'],'NOT_APPLICABLE')
    def test_na_conflict(self): self.s['management']['lines']=[{'name':'aux 0','idle_timeout_seconds':900}]; self.assertEqual(self.row('1.2.6',verified_scope={'aux':False},approved_exceptions=['1.2.6'])['candidate_verdict'],'UNKNOWN')
    def test_legacy_pass(self): self.s['identity']['banners']=[{'type':'login','text_present':True}]; r=self.row('1.3.2'); self.assertEqual(r['candidate_verdict_before_guard'],'PASS'); self.assertEqual(r['candidate_verdict'],'UNKNOWN')
    def test_legacy_fail(self): self.s['identity']['banners']=[{'type':'login','text_present':False}]; self.assertEqual(self.row('1.3.2')['candidate_verdict'],'UNKNOWN')
    def test_ntp_trust(self):
        self.s['ntp']['servers']=[{'address':'192.0.2.1','authentication_key_id':10}]; self.s['ntp']['authentication_keys']=[{'key_id':10,'algorithm':'md5','secret_configured':True}]; r=self.row('2.3.1.4',verified_inventory=['2.3.1.4']); self.assertIn('NTP_TRUST_NOT_ESTABLISHED',r['guard_blockers'])
    def test_ntp_trusted(self):
        self.s['ntp']['servers']=[{'address':'192.0.2.1','authentication_key_id':10}]; self.s['ntp']['authentication_keys']=[{'key_id':10,'algorithm':'md5','secret_configured':True}]; self.s['ntp']['trusted_key_ids']=[10]; self.assertEqual(self.row('2.3.1.4',verified_inventory=['2.3.1.4'])['candidate_verdict'],'PASS')
    def test_counts(self): self.assertEqual(sum(self.report()['summary']['candidate_verdicts'].values()),87)
    def test_unknown_no_default(self): self.assertEqual(self.row('2.1.5',partial_config=False)['candidate_verdict'],'UNKNOWN')
