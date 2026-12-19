import hashlib,unittest,json
from pathlib import Path
from mv04final2 import evaluate,previous,J,F,J_IDS,F_IDS,status
from test_mv04 import j,f
from test_mv04plus import block
ROOT=Path(__file__).parent
KEY='$9$synthetic-only'
def attest(t,i):return {'sha256':hashlib.sha256(t.encode()).hexdigest(),'complete_rules':[i],'basis':'synthetic fixture: exhaustive inventory for this criterion only'}
def row(t,i,close=False):return next(r for r in evaluate(t,attest(t,i) if close else None)[2] if r['id']==i)
def jt(*x):return j('\n'.join('set '+v for v in x))
def pol(profile='P',key='dnsfilter-profile',extra='set utm-status enable',role='wan',svc='DNS'):
 return f('set hostname F')+block('system interface','edit WAN\nset role '+role+'\nnext')+block('firewall policy','edit 1\nset status enable\nset action accept\nset dstintf WAN\nset service '+svc+'\n'+extra+'\nset '+key+' '+profile+'\nnext')
def profile(b,k,v):return block(b,'edit P\nset '+k+' '+v+'\nnext')
class TestFinal2(unittest.TestCase):
 def test_regression(self):
  for p in (ROOT/'samples').rglob('*.txt'):
   t=p.read_text();a,b,c=previous(t);x,y,z=evaluate(t);self.assertEqual((a,b),(x,y));self.assertEqual(len(c),len(z))
   for r,s in zip(c,z):
    if r['id'] not in {J+i for i in J_IDS}|{F+i for i in F_IDS}:self.assertEqual(r,s)
 def test_j_inventory(self):
  cases={
  '3.2.1':jt('interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24 vrrp-group 1 authentication-key '+KEY),
  '4.11.1':jt('protocols rsvp interface ge-0/0/0.0 authentication-key '+KEY),
  '4.1.1':jt('protocols bgp authentication-key '+KEY,'protocols bgp group G neighbor 192.0.2.2 peer-as 65001'),
  '4.2.1':jt('protocols isis level 2 authentication-type md5','protocols isis level 2 authentication-key '+KEY),
  '4.3.1':jt('protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication md5 1 key '+KEY),
  '4.5.1':jt('protocols rip authentication-type md5','protocols rip authentication-key '+KEY),
  '4.7.1':jt('protocols ldp session-group 192.0.2.0/24 authentication-key '+KEY),
  '4.8.1':jt('protocols msdp peer 192.0.2.2 authentication-key '+KEY),
  '5.3':jt('snmp client-list C default restrict','snmp client-list C 192.0.2.0/24','snmp community TEST client-list-name C'),
  '5.8':jt('snmp interface fxp0.0'), '5.9':jt('snmp interface fxp0.0'),
  '6.10.2.6':jt('system services web-management https interface fxp0.0'),'6.10.2.7':jt('system services web-management https interface fxp0.0'),
  '6.6.2':jt('system login user A class OPS'),'6.6.4':jt('system login class OPS permissions view'),'6.6.5':jt('system login class OPS deny-commands "start shell"'),
  '6.7.5':jt('system ntp server 192.0.2.123 key 1'),'6.8.2':jt('system radius-server 192.0.2.1 secret '+KEY),'6.8.5':jt('system tacplus-server 192.0.2.1 source-address 192.0.2.2')}
  self.assertEqual(set(cases),J_IDS)
  for i,t in cases.items():
   with self.subTest(i=i):
    self.assertEqual(row(t,J+i)['verdict'],'UNKNOWN');self.assertEqual(row(t,J+i,True)['verdict'],'PASS');self.assertEqual(row(j(''),J+i,True)['verdict'],'UNKNOWN');self.assertNotIn(KEY,json.dumps(row(t,J+i,True)))
 def test_j_multiple_entities(self):
  t=jt('system login user A class OPS','system login user B uid 1001');r=row(t,J+'6.6.2',True);self.assertEqual(r['verdict'],'UNKNOWN');self.assertEqual({o['verdict'] for o in r['instance_observations']},{'PASS','UNKNOWN'})
  t=jt('system login user A class OPS','system login user A class OTHER');self.assertEqual(row(t,J+'6.6.2',True)['verdict'],'UNKNOWN')
 def test_bgp_override(self):
  t=jt('protocols bgp authentication-key '+KEY,'protocols bgp group G neighbor 192.0.2.2 authentication-key REDACTED');self.assertEqual(row(t,J+'4.1.1',True)['verdict'],'UNKNOWN')
  t=jt('protocols bgp authentication-key '+KEY,'protocols bgp group G neighbor 192.0.2.2 peer-as 65001','routing-instances X instance-type virtual-router');self.assertEqual(row(t,J+'4.1.1',True)['verdict'],'UNKNOWN')
 def test_oob_negative(self):
  self.assertEqual(row(jt('snmp interface ge-0/0/0.0'),J+'5.9')['verdict'],'FAIL')
  self.assertEqual(row(jt('system services web-management https interface fxp0.0','system services web-management http port 80'),J+'6.10.2.6',True)['verdict'],'UNKNOWN')
 def test_attestation(self):
  t=jt('system login user A class OPS');a=attest(t,J+'6.6.2');
  with self.assertRaises(ValueError):evaluate(t+'\n',a)
  a['basis']='';
  with self.assertRaises(ValueError):evaluate(t,a)
  t=jt('system login user A class OPS','apply-groups G');self.assertEqual(row(t,J+'6.6.2',True)['verdict'],'UNKNOWN')
 def test_f_cases(self):
  cases={'4.1.1':pol(key='ips-sensor')+profile('ips sensor','scan-botnet-connections','block'),'4.3.1':pol()+profile('dnsfilter profile','block-botnet','enable'),'4.3.3':pol()+profile('dnsfilter profile','block-botnet','enable'),'4.5.2':pol(key='application-list')+profile('application list','enforce-default-app-port','enable')}
  self.assertEqual(set(cases)|{'2.4.6'},F_IDS)
  for i,t in cases.items():
   with self.subTest(i=i):self.assertEqual(row(t,F+i)['verdict'],'UNKNOWN');self.assertEqual(row(t,F+i,True)['verdict'],'PASS')
  t=f('set hostname F')+block('firewall local-in-policy','edit 1\nset intf WAN\nset status enable\nset action deny\nnext');self.assertEqual(row(t,F+'2.4.6')['verdict'],'PASS')
 def test_f_correlation(self):
  t=pol()+profile('dnsfilter profile','block-botnet','disable');self.assertEqual(row(t,F+'4.3.1')['verdict'],'FAIL');self.assertEqual(row(t.replace('set dnsfilter-profile P','set dnsfilter-profile Q'),F+'4.3.1',True)['verdict'],'UNKNOWN');self.assertEqual(row(t.replace('set status enable','set status disable'),F+'4.3.1',True)['verdict'],'UNKNOWN');self.assertEqual(row(t.replace('set service DNS','set service CUSTOM'),F+'4.3.1',True)['verdict'],'UNKNOWN')
  t=pol(extra='set utm-status disable')+profile('dnsfilter profile','block-botnet','enable');self.assertEqual(row(t,F+'4.3.3')['verdict'],'FAIL')
  t=pol()+profile('dnsfilter profile','block-botnet','enable');t=t.replace('set block-botnet enable','set block-botnet enable\nunset block-botnet');self.assertEqual(row(t,F+'4.3.1',True)['verdict'],'UNKNOWN')
 def test_f_vdom(self):
  t=pol()+profile('dnsfilter profile','block-botnet','enable');t='#config-version=FGT60F-7.4.3-FW-build2573:vdom=1\n'+t;self.assertEqual(row(t,F+'4.3.1',True)['verdict'],'UNKNOWN')
 def test_counts(self):
  for p in (ROOT/'samples').rglob('*.txt'):
   _,d,r=evaluate(p.read_text());c=[x for x in r if status(x)=='CANDIDATE_EVALUATOR'];self.assertEqual(len(c),133 if d['vendor']=='juniper' else 49)
if __name__=='__main__':unittest.main()
