import copy,json,unittest
from pathlib import Path
from admin_review.core import baseline
from admin_review.dynamic import plan,document,apply,requirements_html,plan_from_report
IR=json.loads(Path('phase5_validation/corpus/ir/IR04-DIAGNOSTIC.json').read_text())
class DynamicTests(unittest.TestCase):
 def setUp(self):self.ir=copy.deepcopy(IR);self.h='a'*64;self.p=plan(self.ir,self.h,True,True);self.d=document(self.p)
 def test_unknown_exact(self):
  expected={x['cis_id'] for x in baseline(self.ir,True,True)['controls'] if x['conditional_status']=='UNKNOWN'}
  self.assertEqual(expected,{c for q in self.p['questions'] for c in q['controls']});self.assertEqual(expected,{x['cis_id'] for x in self.p['unknown_controls']})
 def test_modes_different(self):
  p=plan(self.ir,self.h,False,False);self.assertEqual(p['unknown'],76);self.assertNotEqual(p['binding'],self.p['binding']);self.assertRaises(ValueError,apply,self.ir,self.h,False,False,self.d)
 def test_cfg_mismatch(self):self.assertRaises(ValueError,apply,self.ir,'b'*64,True,True,self.d)
 def test_ir_mismatch(self):
  self.ir['system']['identity']['hostname']='OTHER';self.assertRaises(ValueError,apply,self.ir,self.h,True,True,self.d)
 def test_audit_mismatch(self):
  self.d['binding']['audit_sha256']='b'*64;self.assertRaises(ValueError,apply,self.ir,self.h,True,True,self.d)
 def test_empty(self):
  r=apply(self.ir,self.h,True,True,self.d);self.assertEqual(r['before_counts'],r['after_counts']);self.assertEqual(self.ir,IR)
 def test_synthetic(self):
  self.d.update(reviewer='LAB',evidence_reference='SYNTHETIC',scope={'aux':False,'tty':False},approved_exceptions=['1.2.3','1.2.6','1.2.11','1.1.5','1.2.8']);r=apply(self.ir,self.h,True,True,self.d);self.assertEqual(r['resolved'],5);self.assertEqual(r['after_counts']['UNKNOWN'],25);self.assertEqual({c for x in r['remaining_requests'] for c in x['controls']},set(r['remaining_unknown']));self.assertEqual(self.ir,IR)
 def test_no_arbitrary_verdict(self):self.d['status']='PASS';self.assertRaises(ValueError,apply,self.ir,self.h,True,True,self.d)
 def test_html_escape(self):
  p=copy.deepcopy(self.p);p['hostname']='<script>x</script>';self.assertNotIn('<script>',requirements_html(p))
 def test_archived_parity(self):
  r=baseline(self.ir,True,True);self.assertEqual(plan_from_report(r,self.h,self.p['hostname']),self.p)
if __name__=='__main__':unittest.main()
