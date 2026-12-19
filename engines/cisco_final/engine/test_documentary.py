import copy,json,unittest
from pathlib import Path
from admin_review.dynamic import plan,document,apply
from admin_review.documentary import MEASURES
IR=json.loads(Path('phase5_validation/corpus/ir/IR04-DIAGNOSTIC.json').read_text())
def entry(**kwargs):return dict(reference='SYNTHETIC LAB',observation='Observation fictive de test unitaire, non probante en production.',coverage=True,**kwargs)
class Documentary(unittest.TestCase):
 def setUp(self):
  self.ir=copy.deepcopy(IR);self.p=plan(self.ir,'a'*64,True,True);self.d=document(self.p);self.d.update(reviewer='LAB',evidence_reference='SYNTHETIC')
 def run_doc(self):return apply(self.ir,'a'*64,True,True,self.d)
 def test_all_unknown_expert_path(self):
  self.d['reviewed_checks']={x['cis_id']:entry(criterion_satisfied=False,applicable=True) for x in self.p['unknown_controls']};r=self.run_doc();self.assertEqual(r['after_counts']['UNKNOWN'],0);self.assertEqual(r['documentary_summary']['HUMAN_REVIEWED_CRITERION'],30);self.assertEqual(self.ir,IR);self.assertEqual(r['before_counts'],self.p['baseline_counts'])
 def test_logging_measure(self):
  self.d['measurements']={'logging_enabled':entry(value=True)};r=self.run_doc();self.assertEqual(next(x for x in r['controls'] if x['cis_id']=='2.2.1')['after'],'PASS');self.assertEqual(r['documentary_summary']['DOCUMENT_MEASUREMENT'],1)
 def test_conflicting_evidence(self):
  self.d['measurements']={'logging_enabled':entry(value=True)};self.d['reviewed_checks']={'2.2.1':entry(criterion_satisfied=False,applicable=True)};r=self.run_doc();self.assertEqual(next(x for x in r['controls'] if x['cis_id']=='2.2.1')['origin'],'DOCUMENT_CONFLICT')
 def test_invalid_measure(self):
  self.d['measurements']={'logging_enabled':entry(value='true')};self.assertRaises(ValueError,self.run_doc)
 def test_out_of_scope(self):
  self.d['reviewed_checks']={'2.1.1.1.1':entry(criterion_satisfied=True,applicable=True)};self.assertRaises(ValueError,self.run_doc)
 def test_missing_coverage(self):
  e=entry(value=True);e['coverage']=False;self.d['measurements']={'logging_enabled':e};self.assertRaises(ValueError,self.run_doc)
 def test_no_free_verdict(self):
  self.d['reviewed_checks']={'2.2.1':entry(verdict='PASS',applicable=True)};self.assertRaises(ValueError,self.run_doc)
 def test_legacy_document(self):
  self.d.pop('measurements');self.d.pop('reviewed_checks');self.assertEqual(self.run_doc()['after_counts'],self.p['baseline_counts'])
if __name__=='__main__':unittest.main()
