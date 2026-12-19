import unittest,json
from pathlib import Path
from mv04plus import evaluate,J_IDS,F_IDS
from mv04 import evaluate as old
from test_mv04 import j,f,J,F
ROOT=Path(__file__).parent

def v(t,i):return next(x['verdict'] for x in evaluate(t)[2] if x['id']==i)
def block(b,s):return 'config '+b+'\n'+s+'\nend\n'
class TestPlus(unittest.TestCase):
 def test_preserve_base(self):
  for p in (ROOT/'samples').rglob('*.txt'):
   a,b,c=old(p.read_text());x,y,z=evaluate(p.read_text());self.assertEqual(a,x);self.assertEqual(b,y)
   for r,s in zip(c,z):
    if r['implemented'] or r['verdict']=='MANUAL':self.assertEqual(r,{k:v for k,v in s.items() if k!='evaluation_layer'})
   self.assertEqual(sum(r['implemented'] for r in z),63 if y['vendor']=='juniper' else 40)
 def test_j_scalar(self):
  for i,key,good,bad in [('6.18','time-zone','UTC','Europe/Paris'),('6.6.11','login password minimum-length','12','8'),('6.6.1.1','login retry-options tries-before-disconnect','3','5'),('6.6.12','login password format','sha512','md5')]:
   with self.subTest(i=i):
    self.assertEqual(v(j('set system '+key+' '+good),J+i),'PASS');self.assertEqual(v(j('set system '+key+' '+bad),J+i),'FAIL');self.assertEqual(v(j(''),J+i),'UNKNOWN');self.assertEqual(v(j('set system '+key+' '+good+'\nset system '+key+' '+bad),J+i),'UNKNOWN')
 def test_inactive(self):self.assertEqual(v(j('set system no-redirects\ndeactivate system no-redirects'),J+'6.21'),'UNKNOWN')
 def test_scope(self):self.assertEqual(v(j('set system no-redirects\nset apply-groups G'),J+'6.21'),'UNKNOWN')
 def test_forbidden(self):self.assertEqual(v(j('set system services ftp'),J+'6.10.8'),'FAIL');self.assertEqual(v(j(''),J+'6.10.8'),'UNKNOWN')
 def test_distinct_ntp(self):
  x='set system ntp server 192.0.2.1\n';self.assertEqual(v(j(x*3),J+'6.7.2'),'UNKNOWN');self.assertEqual(v(j(x+'set system ntp server 192.0.2.2\nset system ntp server 192.0.2.3'),J+'6.7.2'),'PASS')
 def test_distinct_syslog(self):
  x='set system syslog host 192.0.2.1 any info\n';self.assertEqual(v(j(x*2),J+'6.12.2'),'UNKNOWN');self.assertEqual(v(j(x+'set system syslog host 192.0.2.2 any info'),J+'6.12.2'),'PASS')
 def test_f_ports(self):
  self.assertEqual(v(f('set admin-port 8080\nset admin-sport 8443'),F+'2.4.7'),'PASS');self.assertEqual(v(f('set admin-port 80'),F+'2.4.7'),'FAIL');self.assertEqual(v(f('set admin-port 8080'),F+'2.4.7'),'UNKNOWN')
 def test_f_unset_conflict(self):
  for x in ['set admin-port 8080\nunset admin-port','set admin-port 8080\nset admin-port 80']:
   self.assertEqual(v(f(x+'\nset admin-sport 8443'),F+'2.4.7'),'UNKNOWN')
 def test_f_policy_context(self):
  a='edit 1\nset action accept\nset service HTTPS\nnext\nedit 2\nset action deny\nset service ALL\nnext';self.assertEqual(v(f('set hostname F')+block('firewall policy',a),F+'3.2'),'UNKNOWN');self.assertEqual(v(f('set hostname F')+block('firewall policy',a.replace('action deny','action accept')),F+'3.2'),'FAIL')
 def test_f_vdom(self):self.assertEqual(v('#config-version=FGT60F-7.4.3-FW-build2573:vdom=1\n'+f('set admin-port 80'),F+'2.4.7'),'UNKNOWN')
 def test_f_tls(self):
  t=f('set hostname F')+block('vpn ssl settings','set ssl-max-proto-ver tls1-3\nset ssl-min-proto-ver tls1-2\nset algorithm high');self.assertEqual(v(t,F+'6.1.2'),'PASS');self.assertEqual(v(t.replace('tls1-2','tls1-0'),F+'6.1.2'),'FAIL')
 def test_f_ha_conflict(self):
  t=f('set hostname F')+block('system ha','set ha-mgmt-status enable\nconfig ha-mgmt-interfaces\nedit 1\nset interface mgmt\nunset interface\nnext\nend');self.assertEqual(v(t,F+'2.5.3'),'UNKNOWN')
 def test_no_absence(self):
  self.assertEqual(v(f('set hostname F'),F+'2.4.1'),'UNKNOWN');self.assertEqual(v(j(''),J+'6.13'),'UNKNOWN')
 def test_manual_counts(self):
  for t,c in [(j(''),32),(f('set hostname F'),13)]:self.assertEqual(sum(r['verdict']=='MANUAL' for r in evaluate(t)[2]),c)
if __name__=='__main__':unittest.main()
