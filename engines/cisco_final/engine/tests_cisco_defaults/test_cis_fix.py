import unittest
from tests_cisco_defaults.test_aaa_candidate import canonical
from cisco_defaults.verdicts_final import run
class Fix(unittest.TestCase):
 def setUp(self): self.ir=canonical();self.ir['device']['software_version']='15.4'
 def rows(self,**kw):return {r['cis_id']:r for r in run(self.ir,**kw)['controls']}
 def cond(self):return self.rows(partial_config=False,declare_complete=True)
 def test_empty_communities(self):
  for cid in ('1.5.2','1.5.3','1.5.4'):
   r=self.cond()[cid];self.assertEqual(r['status'],'UNKNOWN');self.assertEqual(r['conditional_status'],'PASS');self.assertTrue(r['conditional_only']);self.assertTrue(r['assumptions'])
 def test_no_declaration(self):
  for cid in ('1.5.2','1.5.3','1.5.4'):self.assertEqual(self.rows()[cid]['conditional_status'],'UNKNOWN')
 def test_hidden_users(self):self.assertEqual(self.cond()['1.5.10']['conditional_status'],'UNKNOWN')
 def test_snmp_intent(self):self.assertEqual(self.cond()['1.5.1']['conditional_status'],'UNKNOWN')
 def test_ntp_missing(self):
  self.ir['system']['ntp']['servers']=[dict(address='192.0.2.101')];r=self.cond()['2.3.1.1'];self.assertEqual(r['status'],'UNKNOWN');self.assertEqual(r['conditional_status'],'FAIL')
 def test_ntp_no_server(self):self.assertEqual(self.cond()['2.3.1.1']['conditional_status'],'UNKNOWN')
 def test_ntp_explicit(self):
  self.ir['system']['ntp']['servers']=[dict(address='192.0.2.101')];self.ir['system']['ntp']['authentication_enabled']=True;self.assertEqual(self.cond()['2.3.1.1']['status'],'PASS')
if __name__=='__main__':unittest.main()
