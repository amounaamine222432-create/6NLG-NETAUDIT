import unittest,copy,json
from pathlib import Path
from admin_review.dynamic import plan,document,apply
from review_remaining import synthetic
class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.ir=json.loads((Path(__file__).parent/'review10_lab_ir.json').read_text()); self.h='a'*64;self.p=plan(self.ir,self.h,True,False)
    def test_baseline(self):self.assertEqual(self.p['baseline_counts'],dict(PASS=49,FAIL=11,UNKNOWN=10,NOT_APPLICABLE=17))
    def test_blank(self):self.assertEqual(apply(self.ir,self.h,True,False,document(self.p))['after_counts'],self.p['baseline_counts'])
    def test_simulation(self):
        orig=copy.deepcopy(self.ir);r=apply(self.ir,self.h,True,False,synthetic(self.p));self.assertEqual(r['after_counts'],dict(PASS=53,FAIL=12,UNKNOWN=0,NOT_APPLICABLE=22));self.assertEqual(r['resolved'],10);self.assertEqual(r['new_unknown'],0);self.assertEqual(orig,self.ir)
        self.assertTrue(all(x['before']==x['after'] for x in r['controls'] if x['before']!='UNKNOWN'))
    def test_binding(self):self.assertRaises(ValueError,apply,self.ir,'b'*64,True,False,synthetic(self.p))
    def test_no_unapproved_scope(self):
        d=synthetic(self.p);d['approved_exceptions']=[];r=apply(self.ir,self.h,True,False,d);self.assertIn('1.1.5',r['remaining_unknown'])
    def test_wrong_device(self):
        p=copy.deepcopy(self.p);p['hostname']='OTHER';self.assertRaises(ValueError,synthetic,p)
if __name__=='__main__':unittest.main()
