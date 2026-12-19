import copy,json,unittest
from pathlib import Path
from mv06a import ROOT,evaluate,inventory,digest,F,cd,SCOPES
from mv03 import detect
class TestMV06A(unittest.TestCase):
    def setUp(self):
        self.p=json.loads((ROOT/'profiles_mv06a.json').read_text())
        self.c=json.loads((ROOT/'lab_profiles_cd.json').read_text())
        self.g='fortigate-compliant';self.b='fortigate-noncompliant'
        self.orig={p.stem:p.read_text() for p in (ROOT/'samples/fortigate').glob('*.txt')}
        self.en={p.stem:p.read_text() for p in (ROOT/'samples_mv06a').glob('*.txt')}
    def run_case(self,t=None,scopes=None,k=None,expanded=True):
        k=k or self.g
        t=t if t is not None else (self.en if expanded else self.orig)[k]
        c=copy.deepcopy(self.c[k]);c['sha256']=c['ab']['sha256']=digest(t)
        p=dict(mode='LAB_MV06A',basis='synthetic_fixture_inventory',sha256=digest(t),scopes=sorted(SCOPES) if scopes is None else scopes)
        return {r['id']:r for r in evaluate(t,c,p)[2]}
    def v(self,i,**kwargs):return self.run_case(**kwargs)[F+i]['verdict']
    def test_strict_historical_bytes(self):
        for p in (ROOT/'samples').glob('*/*.txt'):
            t=p.read_text();ir,d,r=evaluate(t)
            self.assertEqual((ir,d,r),cd(t))
            for key,a in [('strict',r),('normalized',ir),('diagnostics',d)]:
                self.assertEqual(json.loads(json.dumps(a)),json.loads((ROOT/'results_mv05cd'/p.stem/(key+'.json')).read_text()))
    def test_lab_historical_bytes(self):
        for p in (ROOT/'samples').glob('*/*.txt'):
            t=p.read_text();a=evaluate(t,self.c[p.stem])[2]
            self.assertEqual(json.loads(json.dumps(a)),json.loads((ROOT/'results_mv05cd'/p.stem/'lab_cd.json').read_text()))
    def test_preserve_enriched_and_ir(self):
        for k,t in self.en.items():
            ep=self.p[k]['enriched']
            a=cd(t,ep['cd']);b=evaluate(t,ep['cd'],ep['mv06a'])
            self.assertEqual(a[:2],b[:2])
            for x,y in zip(a[2],b[2]):
                self.assertEqual(x['id'],y['id'])
                if x['verdict']!='UNKNOWN':self.assertEqual(x,y)
                elif x!=y:self.assertEqual(y['evidence_sha256'],digest(t))
    def test_detector_security_level(self):
        self.assertEqual(detect(self.en[self.g]),'fortinet')
    def test_detector_true_ambiguity(self):
        with self.assertRaises(ValueError):detect(self.en[self.g]+'\nset system host-name j\n')
    def test_invalid_hash(self):
        with self.assertRaises(ValueError):evaluate(self.orig[self.g],self.c[self.g],dict(self.p[self.g]['original'],sha256='0'*64))
    def test_scope_absent(self):
        self.assertEqual(self.v('2.1.5',scopes=[]),'UNKNOWN')
    def test_version_gate(self):
        self.assertEqual(self.v('2.1.5',t=self.en[self.g].replace('7.4.3','7.4.4')),'UNKNOWN')
    def test_vdom_gate(self):
        self.assertEqual(self.v('2.1.5',t=self.en[self.g].replace('vdom=0','vdom=1')),'UNKNOWN')
    def test_duplicate_header(self):
        self.assertEqual(self.v('2.1.5',t=self.en[self.g]+self.en[self.g].splitlines()[0]+'\n'),'UNKNOWN')
    def test_unset(self):
        self.assertEqual(self.v('2.1.5',t=self.en[self.g].replace('set hostname "fw-branch-01"','unset hostname')),'UNKNOWN')
    def test_duplicate_field(self):
        self.assertEqual(self.v('2.1.5',t=self.en[self.g].replace('set hostname "fw-branch-01"','set hostname "fw-branch-01"\n    set hostname "other"')),'UNKNOWN')
    def test_hostname_nominal(self):
        self.assertEqual(self.v('2.1.5',expanded=False),'PASS')
    def test_factory_hostname(self):
        self.assertEqual(self.v('2.1.5',k=self.b),'FAIL')
    def test_trusthost_valid(self):
        self.assertEqual(self.v('2.4.2',expanded=False),'PASS')
    def test_admin_without_trusthost(self):
        t=self.en[self.g].replace('        set trusthost1 192.0.2.0 255.255.255.0\n','')
        self.assertEqual(self.v('2.4.2',t=t),'UNKNOWN')
    def test_snmp_hosts(self):
        self.assertEqual(self.v('2.3.2'),'PASS');self.assertEqual(self.v('2.3.2',k=self.b),'FAIL')
    def test_snmp_queries(self):
        self.assertEqual(self.v('2.3.3'),'PASS');self.assertEqual(self.v('2.3.3',k=self.b),'FAIL')
    def test_snmp_new_incomplete_user(self):
        t=self.en[self.g].replace('end\nconfig system ha','    edit "other"\n        set status enable\n    next\nend\nconfig system ha',1)
        self.assertEqual(self.v('2.3.3',t=t),'UNKNOWN')
    def test_policy_services(self):
        self.assertEqual(self.v('3.2'),'PASS');self.assertEqual(self.v('3.2',k=self.b),'FAIL')
    def test_custom_service_group(self):
        t=self.en[self.g]+'\nconfig firewall service group\n edit "DNS"\n set member "ALL"\n next\nend\n'
        self.assertEqual(self.v('3.2',t=t),'UNKNOWN')
    def test_missing_policy_status(self):
        t=self.en[self.g].replace('        set status enable\n        set service "DNS"','        set service "DNS"',1)
        self.assertEqual(self.v('3.2',t=t),'UNKNOWN')
    def test_logs_same_default(self):
        r=self.run_case(expanded=False)[F+'3.4'];self.assertEqual(r['verdict'],'FAIL');self.assertIn('7.4.3',r['evidence_source'])
    def test_logs_enriched_pass(self):
        self.assertEqual(self.v('3.4'),'PASS')
    def test_logs_missing_scope(self):
        self.assertEqual(self.v('3.4',expanded=False,scopes=['policy']),'UNKNOWN')
    def test_implicit_one_disabled(self):
        t=self.en[self.g].replace('set fwpolicy6-implicit-log enable','set fwpolicy6-implicit-log disable')
        self.assertEqual(self.v('3.4',t=t),'FAIL')
    def test_unresolved_profile_reference(self):
        t=self.en[self.g].replace('set dnsfilter-profile "default"','set dnsfilter-profile "absent"')
        self.assertEqual(self.v('4.3.3',t=t),'UNKNOWN')
    def test_profiles_nominal(self):
        for i in ('4.1.1','4.3.1','4.3.3','4.5.2'):self.assertEqual(self.v(i),'PASS')
    def test_profiles_unbound(self):
        t=self.en[self.g].replace('        set ips-sensor "lab-ips"\n','')
        self.assertEqual(self.v('4.1.1',t=t),'UNKNOWN')
    def test_profile_group_unresolved(self):
        t=self.en[self.g].replace('set ips-sensor "lab-ips"','set ips-sensor "lab-ips"\n        set profile-type group')
        self.assertEqual(self.v('4.1.1',t=t),'UNKNOWN')
    def test_utm_disabled(self):
        t=self.en[self.g].replace('set utm-status enable','set utm-status disable')
        self.assertEqual(self.v('4.3.3',t=t),'FAIL')
    def test_vpn_explicit_disable(self):
        self.assertEqual(self.v('6.1.1'),'NA');self.assertEqual(self.v('6.1.2'),'NA')
    def test_vpn_absence_not_na(self):
        self.assertEqual(self.v('6.1.1',expanded=False),'UNKNOWN')
    def test_diagnostic_only(self):
        for i in ('2.4.8','3.3','5.1.1','4.2.3'):self.assertEqual(self.v(i),'UNKNOWN')
    def test_original_counts(self):
        self.assertEqual(sum(r['verdict']=='UNKNOWN' for r in self.run_case(expanded=False).values()),24)
    def test_enriched_counts(self):
        self.assertEqual(sum(r['verdict']=='UNKNOWN' for r in self.run_case().values()),4)
        self.assertEqual(sum(r['verdict']=='UNKNOWN' for r in self.run_case(k=self.b).values()),9)
if __name__=='__main__':unittest.main()
