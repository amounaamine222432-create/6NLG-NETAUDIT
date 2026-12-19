import unittest,json
from mv05ab import *
class TestAB(unittest.TestCase):
 def setUp(self):
  self.t=(ROOT/'samples/juniper-junos/juniper-junos-compliant.txt').read_text();self.p=json.loads((ROOT/'lab_profiles.json').read_text())['juniper-junos-compliant']
 def rows(self,t,p):return {r['id']:r['verdict'] for r in evaluate(t,p)[2]}
 def test_strict(self):self.assertEqual(evaluate(self.t),previous(self.t))
 def test_lab(self):self.assertEqual(self.rows(self.t,self.p)[J+'4.1.1'],'NA')
 def test_hash(self):
  with self.assertRaises(ValueError):evaluate(self.t+'\n',self.p)
 def test_present(self):
  t=self.t+'\nset protocols bgp group X neighbor 192.0.2.1\n';self.assertNotEqual(self.rows(t,dict(self.p,sha256=digest(t)))[J+'4.1.1'],'NA')
 def test_inheritance(self):
  t=self.t+'\nset groups G protocols bgp group X neighbor 192.0.2.1\nset apply-groups G\n';self.assertEqual(evaluate(t,dict(self.p,sha256=digest(t))),previous(t))
 def test_no_scope(self):self.assertEqual(evaluate(self.t,dict(self.p,complete_scopes=[])),previous(self.t))
 def test_preserve(self):
  a=self.rows(self.t,None);b=self.rows(self.t,self.p);self.assertTrue(all(b[k]==v for k,v in a.items() if v!='UNKNOWN'))
 def test_fortinet(self):
  t=(ROOT/'samples/fortigate/fortigate-compliant.txt').read_text();p=json.loads((ROOT/'lab_profiles.json').read_text())['fortigate-compliant'];self.assertEqual(evaluate(t,p),previous(t))
