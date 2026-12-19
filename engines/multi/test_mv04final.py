import unittest,json
from pathlib import Path
from mv04final import evaluate,previous,J,F,J_IDS,F_IDS,LISTS,status
from test_mv04 import j,f
from test_mv04plus import block
ROOT=Path(__file__).parent
def row(t,i):return next(r for r in evaluate(t)[2] if r['id']==i)
class TestFinal(unittest.TestCase):
 def test_regression(self):
  for p in (ROOT/'samples').rglob('*.txt'):
   a,b,c=previous(p.read_text());x,y,z=evaluate(p.read_text());self.assertEqual((a,b),(x,y));self.assertEqual(len(c),len(z))
   for r,s in zip(c,z):
    if r['id'][len(J if y['vendor']=='juniper' else F):] not in (J_IDS if y['vendor']=='juniper' else F_IDS):self.assertEqual(r,s)
    if r['verdict']=='MANUAL':self.assertEqual(r,s)
 def test_lists(self):
  for i,(k,allowed) in LISTS.items():
   with self.subTest(i=i):
    v=sorted(allowed)[0];self.assertEqual(row(j('set system services ssh '+k+' '+v),J+i)['verdict'],'PASS');self.assertEqual(row(j(''),J+i)['verdict'],'UNKNOWN');self.assertEqual(row(j('set system services ssh '+k+' future-algorithm'),J+i)['verdict'],'UNKNOWN')
  self.assertEqual(row(j('set system services ssh ciphers [ aes128-gcm@openssh.com aes128-cbc ]'),J+'6.10.1.7')['verdict'],'FAIL')
  self.assertEqual(row(j('set system services ssh macs [ hmac-sha2-256 hmac-md5 ]'),J+'6.10.1.8')['verdict'],'FAIL')
 def test_single(self):
  cases={'6.22':('system no-redirects-ipv6','PASS'),'6.8.4':('system radius-options password-protocol mschap-v2','PASS'),'6.3.2':('system authentication-order password','FAIL'),'6.10.1.11':('system services ssh hostkey-algorithm no-ssh-dss','PASS'),'6.10.2.3':('system services web-management https system-generated-certificate','FAIL'),'6.10.2.6':('system services web-management https interface fxp0.0','UNKNOWN'),'6.5.1':('system internet-options icmpv4-rate-limit packet-limit 100','PASS'),'6.5.2':('system internet-options icmpv6-rate-limit limit 100','PASS'),'4.10.1':('protocols router-discovery disable','PASS'),'6.10.2.4':('system services web-management session idle-timeout 10','PASS'),'6.10.2.5':('system services web-management session session-limit 9','FAIL'),'5.4':('snmp client-list C default allow','FAIL'),'5.6':('snmp v3 usm local-engine user U privacy-des privacy-password REDACTED','FAIL'),'5.7':('snmp v3 usm local-engine user U authentication-md5 authentication-password REDACTED','FAIL'),'6.10.5.5':('system services rest https cipher-list rsa-with-rc4-md5','FAIL')}
  for i,(p,v) in cases.items():
   with self.subTest(i=i):self.assertEqual(row(j('set '+p),J+i)['verdict'],v);self.assertEqual(row(j('set '+p+'\ndeactivate '+p),J+i)['verdict'],'UNKNOWN')
 def test_hostname(self):self.assertEqual(row('set system host-name SRX-340\n',J+'6.19')['verdict'],'FAIL')
 def test_hostkey(self):
  self.assertEqual(row(j('set system services ssh hostkey-algorithm ssh-dss\nset system services ssh hostkey-algorithm no-ssh-dss'),J+'6.10.1.11')['verdict'],'UNKNOWN')
  self.assertEqual(row(j('\n'.join('set system services ssh hostkey-algorithm '+v for v in ['no-ssh-dss','no-ssh-rsa','no-ssh-ed25519','ssh-ecdsa'])),J+'6.10.1.12')['verdict'],'PASS')
 def test_filter(self):
  s='set interfaces lo0 unit 0 family inet filter input PROTECT';self.assertEqual(row(j(s),J+'3.10')['verdict'],'UNKNOWN');self.assertEqual(row(j(s+'\nset firewall family inet filter PROTECT term T then discard'),J+'3.10')['verdict'],'PASS')
 def test_f_profile(self):
  s=f('set hostname F')+block('dnsfilter profile','edit P\nset log-all-domain disable\nnext');self.assertEqual(row(s,F+'4.3.2')['verdict'],'FAIL');self.assertEqual(row(s.replace('disable','enable'),F+'4.3.2')['verdict'],'UNKNOWN');self.assertEqual(row(s.replace('disable','disable\nunset log-all-domain'),F+'4.3.2')['verdict'],'UNKNOWN')
 def test_scope(self):self.assertEqual(row(j('set system no-redirects-ipv6\nset apply-groups G'),J+'6.22')['verdict'],'UNKNOWN')
 def test_coverage(self):
  seen=set()
  for p in (ROOT/'samples').rglob('*.txt'):
   _,d,rows=evaluate(p.read_text());prefix=J if d['vendor']=='juniper' else F;seen.update(r['id'] for r in rows if r.get('evaluation_layer','').startswith('MV04FINAL'))
  self.assertEqual(seen,{J+i for i in J_IDS}|{F+i for i in F_IDS})
if __name__=='__main__':unittest.main()
