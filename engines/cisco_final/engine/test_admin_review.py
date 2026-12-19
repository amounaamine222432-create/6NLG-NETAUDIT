import unittest,json,copy
from pathlib import Path
from datetime import datetime,timezone,timedelta
from admin_review.core import questionnaire,template,review,baseline
IR=json.loads(Path('phase5_validation/corpus/ir/IR04-DIAGNOSTIC.json').read_text())
class AdminTests(unittest.TestCase):
 def setUp(self):
  self.ir=copy.deepcopy(IR);self.q=questionnaire(self.ir,True,True);self.a=template(self.q);self.a.update(reviewer='LAB',evidence_reference='synthetic test')
 def run_review(self):return review(self.ir,self.a,True,True)
 def test_all_unknown_covered(self):
  expected={x['cis_id'] for x in baseline(self.ir,True,True)['controls'] if x['conditional_status']=='UNKNOWN'}
  self.assertEqual(expected,{c for q in self.q['questions'] for c in q['controls']});self.assertEqual(len(expected),30)
 def test_empty_parity(self):
  r=self.run_review();self.assertEqual(r['before_counts'],r['after_counts']);self.assertEqual(r['resolved'],0);self.assertEqual(self.ir,IR)
 def test_aux_tty(self):
  self.a.update(scope={'aux':False,'tty':False},approved_exceptions=['1.2.3','1.2.6','1.2.11','1.1.5','1.2.8']);r=self.run_review();self.assertEqual(r['resolved'],5);self.assertEqual(r['after_counts']['UNKNOWN'],25)
 def test_no_exception_no_na(self):
  self.a['scope']={'aux':False};self.assertEqual(self.run_review()['resolved'],0)
 def test_wrong_snapshot(self):
  self.a['snapshot_sha256']='wrong';self.assertRaises(ValueError,self.run_review)
 def test_reject_direct_verdict(self):
  self.a['verdict']='PASS';self.assertRaises(ValueError,self.run_review)
 def test_reject_unknown_scope(self):
  self.a['scope']={'fake':True};self.assertRaises(ValueError,self.run_review)
 def test_notes_no_effect(self):
  self.a['notes']={'1.2.3':'manual claim'};self.assertEqual(self.run_review()['resolved'],0)
 def test_reviewer_required(self):
  self.a.update(reviewer='',scope={'aux':False});self.assertRaises(ValueError,self.run_review)
 def test_partial_no_inventory(self):
  q=questionnaire(self.ir,False,False);self.assertFalse(any(x['kind']=='inventory' for x in q['questions']))
 def test_expired_operational_no_loss(self):
  self.a.update(collected_at=(datetime.now(timezone.utc)-timedelta(days=2)).isoformat(),outputs={'show version':'R-6NLG-DEFAULTS uptime is 1 day','show logging':'Syslog logging: enabled'});r=self.run_review();self.assertFalse(r['operational_observations']['fresh_24h']);self.assertEqual(r['before_counts'],r['after_counts'])
 def test_fresh_logging(self):
  self.a.update(collected_at=datetime.now(timezone.utc).isoformat(),outputs={'show version':'R-6NLG-DEFAULTS uptime is 1 day','show logging':'Syslog logging: enabled'});r=self.run_review();self.assertTrue(r['operational_observations']['hostname_verified']);x=next(x for x in r['controls'] if x['cis_id']=='2.2.1');self.assertEqual(x['after'],'PASS');self.assertEqual(r['resolved'],1)
if __name__=='__main__':unittest.main()
