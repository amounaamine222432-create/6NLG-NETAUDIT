import unittest,json,copy
from pathlib import Path
from cisco_defaults.snmp_lab import assess
from cisco_defaults.verdicts_final import run
from cisco_defaults.cli_review_v3 import digest
F=Path(__file__).resolve().parent.parent/'fixture02'
class SNMP(unittest.TestCase):
 def setUp(self):
  self.d=json.loads((F/'02_normalisation_ir.json').read_text());self.profile=json.loads((F/'lab_profile.json').read_text());self.p=self.profile['policy'];self.s=self.d['system']['snmp']
 def check(self,n,v):
  r=assess(self.d,self.p,'1.5.'+str(n));self.assertEqual(r[0] if r else None,v)
 def test_active_v2(self):
  for n,v in [(1,'NOT_APPLICABLE'),(6,'FAIL'),(7,'FAIL'),(8,'FAIL'),(9,'NOT_APPLICABLE'),(10,'NOT_APPLICABLE')]:self.check(n,v)
 def test_no_scope(self):
  self.p.pop('snmp_scope');self.check(7,None)
 def test_no_inventory(self):
  self.p['snmp_scope']['v3_inventory_complete']=False;self.check(9,None);self.check(10,None)
 def test_no_completeness(self):
  self.p['snmp_scope']['configuration_complete']=False;self.check(7,None)
 def test_unused_active(self):
  self.p['snmp_scope']['required']=False;self.check(1,'FAIL')
 def test_disabled(self):
  self.p['snmp_scope']['required']=False;self.s.update(enabled=False,communities=None);self.check(1,'PASS');self.check(7,'NOT_APPLICABLE')
 def test_conflict(self):
  self.s['enabled']=False;self.check(7,None)
 def test_v3_conflict(self):
  self.s['groups']=[{'name':'g','security_level':'priv'}];self.check(9,None)
 def test_acl_pass(self):
  self.s['communities'][0]['access_list']='ACL-MANAGEMENT';self.check(6,'PASS')
 def test_acl_wrong_scope(self):
  self.s['communities'][0]['access_list']='ACL-MANAGEMENT';self.p['snmp_scope']['allowed_sources']=['10.0.0.0/8'];self.check(6,'FAIL')
 def test_acl_missing(self):
  self.s['communities'][0]['access_list']='MISSING';self.check(6,'FAIL')
 def test_acl_unsupported(self):
  self.s['communities'][0]['access_list']='EDGE-IN';self.check(6,None)
 def test_host_and_traps(self):
  self.s.update(hosts=[{'host':'192.0.2.2'}],snmp_traps_enabled=True);self.check(7,'PASS');self.check(8,'PASS')
 def v3(self):
  self.p['snmp_scope']['v3_present']=True;self.s['groups']=[{'name':'g','security_level':'priv'}];self.s['users']=[{'version':'3','group_reference':'g','privacy_algorithm':'aes128','privacy_secret_configured':True}]
 def test_mixed(self):
  self.v3();self.check(9,'PASS');self.check(10,'PASS');self.check(6,'FAIL')
 def test_v3_only(self):
  self.v3();self.s['communities']=None;self.check(6,'NOT_APPLICABLE');self.check(10,'PASS')
 def test_v3_weak(self):
  self.v3();self.s['users'][0]['privacy_algorithm']='des';self.check(10,'FAIL');self.s['groups'][0]['security_level']='auth';self.check(9,'FAIL')
 def test_v3_unknown_aes(self):
  self.v3();self.s['users'][0]['privacy_algorithm']='aes';self.check(10,None)
 def test_v3_hidden_users(self):
  self.v3();self.s['users']=None;self.check(10,None)
 def test_native(self):
  kw=dict(partial_config=False,declare_complete=True,assume_ios15_defaults=True); a=run(self.d,**kw);b=run(self.d,lab_profile=self.profile,**kw)
  self.assertEqual(b['conditional_counts'],{'PASS':43,'FAIL':20,'UNKNOWN':0,'NOT_APPLICABLE':24});self.assertEqual([(r['cis_id'],r['status'],r['reason']) for r in a['controls']],[(r['cis_id'],r['status'],r['reason']) for r in b['controls']]);self.assertEqual(a['conditional_counts']['UNKNOWN'],13)
