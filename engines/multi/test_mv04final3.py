import unittest
from mv04final3 import evaluate,previous,J,F,J_IDS,F_IDS,DIAG_J,DIAG_F,status,ROOT
from test_mv04final2 import jt,attest,KEY
from test_mv04 import f
from test_mv04plus import block

def row(t,i,close=False):return next(r for r in evaluate(t,attest(t,i) if close else None)[2] if r['id']==i)
class TestFinal3(unittest.TestCase):
 def test_regression(self):
  for p in (ROOT/'samples').rglob('*.txt'):
   t=p.read_text();a,b,c=previous(t);x,y,z=evaluate(t);self.assertEqual((a,b),(x,y));self.assertEqual(len(c),len(z))
   for r,s in zip(c,z):
    if r['id'] not in {J+i for i in J_IDS}|{F+i for i in F_IDS}:self.assertEqual(r,s)
 def test_coverage(self):
  for t,p,ids,diag in [(jt('system host-name R'),J,J_IDS,DIAG_J),(f('set hostname F'),F,F_IDS,DIAG_F)]:
   for i in ids:self.assertEqual(status(row(t,p+i)),'DIAGNOSTIC_ONLY' if i in diag else 'CANDIDATE_EVALUATOR')
 def test_diagnostics(self):
  for i in DIAG_J:self.assertEqual(row(jt('system host-name R'),J+i,True)['verdict'],'UNKNOWN')
  self.assertEqual(row(f('set hostname F'),F+'3.3',True)['verdict'],'UNKNOWN')
 def test_attestation(self):
  t=jt('system host-name R');a=attest(t,J+'4.3.2');a['sha256']='bad'
  with self.assertRaises(ValueError):evaluate(t,a)
 def test_protocol_absence(self):
  t=jt('system host-name R');self.assertEqual(row(t,J+'4.3.2')['verdict'],'UNKNOWN');self.assertEqual(row(t,J+'4.3.2',True)['verdict'],'NA')
 def test_routing_instance(self):
  t=jt('routing-instances X instance-type virtual-router');self.assertEqual(row(t,J+'4.3.2',True)['verdict'],'UNKNOWN')
 def test_dhcp(self):
  t=jt('system services dhcp-local-server group G interface ge-0/0/0.0');self.assertEqual(row(t,J+'6.10.10',True)['verdict'],'UNKNOWN')
 def test_virtual_patch(self):
  for v,expected in [('disable','FAIL'),('enable','UNKNOWN')]:
   t=f('set hostname F')+block('firewall local-in-policy','edit 1\nset status enable\nset action accept\nset virtual-patch '+v+'\nnext');self.assertEqual(row(t,F+'2.4.8',True)['verdict'],expected)
 def test_hardware(self):
  t=jt('system pic-console-authentication encrypted-password '+KEY);self.assertEqual(row(t,J+'6.23',True)['verdict'],'UNKNOWN')
 def test_active_key(self):
  t=jt('protocols ldp session-group 192.0.2.0/24 authentication-key-chain K','protocols ldp session-group 192.0.2.0/24 authentication-algorithm aes-128-cmac-96','security authentication-key-chains key-chain K key 1 secret '+KEY,'security authentication-key-chains key-chain K key 1 start-time 2026-01-01');self.assertEqual(row(t,J+'4.7.2',True)['verdict'],'UNKNOWN')
