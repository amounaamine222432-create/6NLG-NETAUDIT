import unittest,json,copy
from pathlib import Path
from mv06c import evaluate,digest,J,F,baseline
from mv06b import evaluate as b
ROOT=Path(__file__).resolve().parent
P=json.loads((ROOT/'profiles_mv06c.json').read_text())
N='juniper-junos-compliant';W='juniper-junos-noncompliant';A='fortigate-compliant';D='fortigate-noncompliant'
class MV06C(unittest.TestCase):
 def fixture(self,n=N,e=True):
    p=copy.deepcopy(P[n]['enriched' if e else 'original'])
    folder='samples_mv06c' if e else ('samples_mv06a' if n.startswith('fortigate') else 'samples_mv06b')
    return (ROOT/folder/(n+'.txt')).read_text(),p
 def run_case(self,n=N,e=True,replace=None,append='',scope=None):
    t,p=self.fixture(n,e)
    if replace:t=t.replace(*replace,1)
    t+=append
    for q in [p['cd'],p['cd']['ab'],p.get('a',p.get('b')),p['c']]:q['sha256']=digest(t)
    if scope is not None:p['c']['scopes']=scope
    out=evaluate(t,p['cd'],p.get('b'),p.get('a'),p['c'])
    return {r['id'][len(F if n.startswith('fortigate') else J):]:r for r in out[2]}
 def v(self,i,**kwargs):return self.run_case(**kwargs)[i]['verdict']
 def test_strict(self):
    for n in P:
     for e in (False,True):
      t,p=self.fixture(n,e);self.assertEqual(evaluate(t),b(t))
 def test_no_c(self):
    for n in P:
     t,p=self.fixture(n);self.assertEqual(evaluate(t,p['cd'],p.get('b'),p.get('a')),baseline(n,t,p))
 def test_previous_verdicts(self):
    for n in P:
     for e in (False,True):
      t,p=self.fixture(n,e);old=baseline(n,t,p);new=evaluate(t,p['cd'],p.get('b'),p.get('a'),p['c'])
      self.assertEqual(old[:2],new[:2])
      for x,y in zip(old[2],new[2]):
       if x['verdict']!='UNKNOWN':self.assertEqual(x,y)
 def test_known_across_enrichment(self):
    for n in P:
     t,p=self.fixture(n,False);old=baseline(n,t,p)
     t,p=self.fixture(n);new=evaluate(t,p['cd'],p.get('b'),p.get('a'),p['c'])
     for x,y in zip(old[2],new[2]):
      if x['verdict']!='UNKNOWN':self.assertEqual(x['verdict'],y['verdict'])
 def test_wrong_hash(self):
    t,p=self.fixture();p['c']['sha256']='0'*64
    with self.assertRaises(ValueError):evaluate(t,p['cd'],p['b'],profile=p['c'])
 def test_wrong_vendor(self):
    t,p=self.fixture();p['c']['vendor']='fortinet'
    with self.assertRaises(ValueError):evaluate(t,p['cd'],p['b'],profile=p['c'])
 def test_wrong_scope(self):
    t,p=self.fixture();p['c']['scopes']=['mixed']
    with self.assertRaises(ValueError):evaluate(t,p['cd'],p['b'],profile=p['c'])
 def test_wrong_mode(self):
    t,p=self.fixture();p['c']['mode']='STRICT'
    with self.assertRaises(ValueError):evaluate(t,p['cd'],p['b'],profile=p['c'])
 def test_no_scope(self):self.assertEqual(self.v('6.13',scope=[]),'UNKNOWN')
 def test_console_default(self):self.assertEqual(self.v('6.11.3',e=False),'FAIL');self.assertEqual(self.v('6.11.4',e=False),'FAIL')
 def test_console_enriched(self):self.assertEqual(self.v('6.11.3'),'PASS');self.assertEqual(self.v('6.11.4'),'PASS')
 def test_autoinstall_absent(self):self.assertEqual(self.v('6.13'),'PASS')
 def test_autoinstall_present(self):self.assertNotEqual(self.v('6.13',append='set system autoinstallation interfaces fxp0 bootp\n'),'PASS')
 def test_deactivate(self):self.assertEqual(self.v('6.13',append='deactivate system services ssh\n'),'UNKNOWN')
 def test_groups(self):self.assertEqual(self.v('6.13',append='set apply-groups G\n'),'UNKNOWN')
 def test_version(self):self.assertEqual(self.v('6.13',replace=('23.2R1.13','23.3R1.1')),'UNKNOWN')
 def test_icmp_both(self):self.assertEqual(self.v('6.5.1'),'PASS');self.assertEqual(self.v('6.5.2'),'PASS')
 def test_icmp_missing_bucket(self):self.assertEqual(self.v('6.5.1',replace=('set system internet-options icmpv4-rate-limit bucket-size 5\n','')),'UNKNOWN')
 def test_icmp_conflict(self):self.assertEqual(self.v('6.5.1',append='set system internet-options icmpv4-rate-limit packet-rate 900\n'),'UNKNOWN')
 def test_icmp_zero(self):self.assertEqual(self.v('6.5.1',replace=('icmpv4-rate-limit packet-rate 1000','icmpv4-rate-limit packet-rate 0')),'UNKNOWN')
 def test_remote_absent(self):self.assertEqual(self.v('6.6.7',e=False),'FAIL')
 def test_remote_class(self):self.assertEqual(self.v('6.6.7'),'PASS')
 def test_remote_invalid(self):self.assertNotEqual(self.v('6.6.7',replace=('user remote class AUDIT','user remote class super-user')),'PASS')
 def test_remote_undefined(self):self.assertNotEqual(self.v('6.6.7',replace=('user remote class AUDIT','user remote class UNKNOWN')),'PASS')
 def test_redacted_secrets(self):self.assertEqual(self.v('6.8.2'),'UNKNOWN');self.assertEqual(self.v('6.9.1'),'UNKNOWN')
 def test_protect_re(self):self.assertEqual(self.v('2.1'),'UNKNOWN')
 def test_av_positive(self):self.assertEqual(self.v('4.2.3',n=A),'PASS')
 def test_av_missing_scan(self):self.assertNotEqual(self.v('4.2.3',n=A,replace=('            set av-scan block\n','')),'PASS')
 def test_av_monitor(self):self.assertEqual(self.v('4.2.3',n=A,replace=('outbreak-prevention block','outbreak-prevention monitor')),'FAIL')
 def test_av_missing_protocol(self):self.assertNotEqual(self.v('4.2.3',n=A,replace=('            set outbreak-prevention block\n','')),'PASS')
 def test_av_missing_ref(self):self.assertNotEqual(self.v('4.2.3',n=A,replace=('        set av-profile "lab-av"\n','')),'PASS')
 def test_av_bad_ref(self):self.assertNotEqual(self.v('4.2.3',n=A,replace=('set av-profile "lab-av"','set av-profile "missing"')),'PASS')
 def test_av_unbound_previous(self):self.assertEqual(self.v('4.2.3',n=A,e=False),'UNKNOWN')
 def test_av_bad_inventory(self):self.assertNotEqual(self.v('4.2.3',n=A,append='config firewall policy\nend\n'),'PASS')
 def test_stitch_positive(self):self.assertEqual(self.v('5.1.1',n=A),'PASS')
 def test_stitch_bad_event(self):self.assertNotEqual(self.v('5.1.1',n=A,replace=('set event-type ioc','set event-type reboot')),'PASS')
 def test_stitch_bad_action(self):self.assertNotEqual(self.v('5.1.1',n=A,replace=('set action-type quarantine\n','set action-type email\n')),'PASS')
 def test_stitch_missing_ref(self):self.assertNotEqual(self.v('5.1.1',n=A,replace=('set action "Lab EMS Quarantine"','set action "unknown"')),'PASS')
 def test_stitch_empty_edit(self):self.assertNotEqual(self.v('5.1.1',n=A,replace=('set action "Lab EMS Quarantine"','')),'PASS')
 def test_license_not_attested(self):self.assertEqual(self.v('2.4.8',n=A),'UNKNOWN')
 def test_isdb_not_attested(self):self.assertEqual(self.v('3.3',n=A),'UNKNOWN')
if __name__=='__main__':unittest.main()
