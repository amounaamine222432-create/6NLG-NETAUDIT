import unittest,json
from pathlib import Path
from mv04pp import evaluate,J_IDS,F_IDS,J_BAD,J_PRESENT,J_NUM,F_PROFILE
from mv04plus import evaluate as old
from test_mv04 import j,f,J,F
from test_mv04plus import block
ROOT=Path(__file__).parent

def row(t,i):return next(r for r in evaluate(t)[2] if r['id']==i)
class TestPP(unittest.TestCase):
 def test_preserve(self):
  for p in (ROOT/'samples').rglob('*.txt'):
   a,b,c=old(p.read_text());x,y,z=evaluate(p.read_text());self.assertEqual((a,b),(x,y))
   for r,s in zip(c,z):
    if r['implemented'] or r['verdict']=='MANUAL':self.assertEqual(r,s)
   self.assertEqual(sum(r['implemented'] for r in z),95 if y['vendor']=='juniper' else 51)
 def test_j_bad(self):
  cases={'3.1.1':'interfaces dl0 unit 0 incoming-map accept-all','3.1.3':'interfaces dl0 unit 0 incoming-map 123','3.5':'interfaces ge-0/0/0 unit 0 proxy-arp restricted','4.2.3':'protocols isis interface all no-authentication-check','4.2.4':'protocols isis interface all loose-authentication-check','4.2.5':'protocols isis interface all no-hello-authentication','4.2.6':'protocols isis interface all no-psnp-authentication','4.2.7':'protocols isis interface all no-csnp-authentication','4.5.2':'protocols rip group G no-check-zero','4.6.2':'protocols ospf area 0 interface ge-0/0/0.0 bfd-liveness-detection authentication loose-check','6.6.13':'system login user X authentication ssh-rsa example','6.9.3':'system root-authentication ssh-ed25519 example','6.7.7':'system ntp authentication-key 1 type md5'}
  self.assertEqual(set(cases),set(J_BAD))
  for i,p in cases.items():
   with self.subTest(i=i):
    self.assertEqual(row(j('set '+p),J+i)['verdict'],'FAIL');self.assertEqual(row(j(''),J+i)['verdict'],'UNKNOWN');self.assertEqual(row(j('set '+p+'\ndeactivate '+p),J+i)['verdict'],'UNKNOWN')
 def test_j_present(self):
  for i,p in J_PRESENT.items():
   with self.subTest(i=i):
    r=row(j('set '+p+' sample'),J+i);self.assertEqual(r['verdict'],'UNKNOWN' if i in ('3.10','6.23','6.4.1') else 'PASS');self.assertTrue(r['lines']);self.assertEqual(row(j(''),J+i)['verdict'],'UNKNOWN')
 def test_j_numeric(self):
  for i,p in J_NUM.items():
   with self.subTest(i=i):
    self.assertEqual(row(j('set '+p+' 4'),J+i)['verdict'],'PASS');self.assertEqual(row(j('set '+p+' 4\nset '+p+' 5'),J+i)['verdict'],'UNKNOWN')
 def test_j_special(self):
  self.assertEqual(row(j('set system accounting events interactive-commands'),J+'6.1.4')['verdict'],'PASS')
  self.assertEqual(row(j('set system login class X idle-timeout 20'),J+'6.6.3')['verdict'],'FAIL')
  self.assertEqual(row(j('set system login class X idle-timeout 20\nset system login class X idle-timeout 5'),J+'6.6.3')['verdict'],'UNKNOWN')
  self.assertEqual(row(j('set system login user A class operator\nset system login user B class read-only'),J+'6.6.6')['verdict'],'FAIL')
  self.assertEqual(row(j('set system login user A class operator\nset system login user A class operator'),J+'6.6.6')['verdict'],'UNKNOWN')
  self.assertEqual(row(j('set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24 vrrp-group 1 authentication-type simple'),J+'3.2.2')['verdict'],'FAIL')
 def test_profiles(self):
  for i,(b,k,v) in F_PROFILE.items():
   with self.subTest(i=i):
    t=f('set hostname F')+block(b,'edit 1\nset '+k+' '+(v or 'dns')+'\nnext');r=row(t,F+i);self.assertEqual(r['verdict'],'UNKNOWN');self.assertTrue(r['lines']);self.assertEqual(r['reason'],'PROFILE_OR_POLICY_WITNESS_REQUIRES_SCOPE')
    t=f('set hostname F')+block(b,'edit 1\nset '+k+' '+(v or 'dns')+'\nunset '+k+'\nnext');self.assertFalse(row(t,F+i)['lines'])
 def test_f_special(self):
  self.assertEqual(row(f('set hostname FortiGate'),F+'2.1.5')['verdict'],'FAIL')
  self.assertEqual(row(f('set hostname branch'),F+'2.1.5')['verdict'],'UNKNOWN')
  t=f('set hostname F')+block('system snmp community','edit 1\nset status enable\nnext');self.assertEqual(row(t,F+'2.3.1')['verdict'],'FAIL')
  t=f('set hostname F')+block('firewall local-in-policy','edit 1\nset action accept\nnext');self.assertTrue(row(t,F+'2.4.6')['lines']);self.assertEqual(row(t,F+'2.4.6')['verdict'],'UNKNOWN')
  t=f('set hostname F')+block('firewall policy','edit 1\nset internet-service-src-name Tor-Exit.Node\nnext');self.assertTrue(row(t,F+'3.3')['lines']);self.assertEqual(row(t,F+'3.3')['verdict'],'UNKNOWN')
  t=f('set hostname F')+block('system automation-stitch','edit "Compromised Host Quarantine"\nset status disable\nnext');self.assertEqual(row(t,F+'5.1.1')['verdict'],'FAIL')
 def test_scope(self):
  self.assertEqual(row(j('set protocols rip group G no-check-zero\nset apply-groups G'),J+'4.5.2')['verdict'],'UNKNOWN')
  self.assertEqual(row('#config-version=FGT60F-7.4.3-FW-build2573:vdom=1\n'+f('set hostname FortiGate'),F+'2.1.5')['verdict'],'UNKNOWN')
 def test_description(self):self.assertEqual(row(j('set protocols isis interface all description "hello no-authentication-check world"'),J+'4.2.3')['verdict'],'UNKNOWN')
 def test_all_registered(self):
  for p in (ROOT/'samples').rglob('*.txt'):
   _,d,rows=evaluate(p.read_text());jun=d['vendor']=='juniper';prefix=J if jun else F
   self.assertEqual({r['id'][len(prefix):] for r in rows if r['evaluation_layer'].startswith('MV04PP')},J_IDS if jun else F_IDS)
if __name__=='__main__':unittest.main()
