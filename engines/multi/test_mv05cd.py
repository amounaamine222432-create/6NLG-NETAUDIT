import copy,json,unittest
from pathlib import Path
from mv05cd import evaluate,ab,digest,ROOT,J,F
class TestCD(unittest.TestCase):
    def setUp(self):
        self.profiles=json.loads((ROOT/'lab_profiles_cd.json').read_text())
        self.samples={p.stem:p.read_text(encoding='utf-8-sig') for p in (ROOT/'samples').glob('*/*.txt')}
        self.j='juniper-junos-compliant';self.jbad='juniper-junos-noncompliant'
        self.f='fortigate-compliant';self.fbad='fortigate-noncompliant'
    def run_case(self,k,text=None,scopes=None):
        t=self.samples[k] if text is None else text
        p=copy.deepcopy(self.profiles[k]);p['sha256']=p['ab']['sha256']=digest(t)
        if scopes is not None:p['complete_scopes']=scopes
        return {r['id']:r for r in evaluate(t,p)[2]}
    def verdict(self,k,i,text=None,scopes=None):
        return self.run_case(k,text,scopes)[(J if k.startswith('juniper') else F)+i]['verdict']
    def test_strict_exact(self):
        for k,t in self.samples.items():
            with self.subTest(k=k):
                self.assertEqual(evaluate(t),ab(t))
                old=ROOT/'results_mv05ab'/k
                for actual,name in zip(evaluate(t),['normalized','diagnostics','strict']):
                    self.assertEqual(json.loads(json.dumps(actual)),json.loads((old/(name+'.json')).read_text()))
    def test_no_cd_scope(self):
        for k,t in self.samples.items():
            p=copy.deepcopy(self.profiles[k]);p['complete_scopes']=[]
            self.assertEqual(evaluate(t,p),ab(t,p['ab']))
    def test_preserve_known_and_ir(self):
        for k,t in self.samples.items():
            x=ab(t,self.profiles[k]['ab']);y=evaluate(t,self.profiles[k])
            self.assertEqual(x[:2],y[:2]);self.assertEqual(len(x[2]),len(y[2]))
            for r,q in zip(x[2],y[2]):
                self.assertEqual(r['id'],q['id'])
                if r['verdict']!='UNKNOWN':self.assertEqual(r,q)
                if r!=q:
                    self.assertEqual(q['previous_verdict'],'UNKNOWN')
                    self.assertEqual(q['evidence_sha256'],digest(t))
                    self.assertEqual(q['qualification'],'LAB_SOURCE_CANDIDATE_ONLY')
    def test_hash(self):
        for k,t in self.samples.items():
            with self.assertRaises(ValueError):evaluate(t+'\n',self.profiles[k])
    def test_cd_hash(self):
        p=copy.deepcopy(self.profiles[self.f]);p['sha256']='0'*64
        with self.assertRaises(ValueError):evaluate(self.samples[self.f],p)
    def test_wrong_vendor(self):
        p=copy.deepcopy(self.profiles[self.f]);p['vendor']='juniper'
        with self.assertRaises(ValueError):evaluate(self.samples[self.f],p)
    def test_unknown_scope(self):
        p=copy.deepcopy(self.profiles[self.j]);p['complete_scopes']=['anything']
        with self.assertRaises(ValueError):evaluate(self.samples[self.j],p)
    def test_timezone_default(self):
        r=self.run_case(self.j)[J+'6.18'];self.assertEqual(r['verdict'],'PASS')
        self.assertEqual(r['evidence_defaults'][0]['value'],'UTC')
    def test_retry_default_failure(self):
        self.assertEqual(self.verdict(self.jbad,'6.6.1.5'),'FAIL')
        self.assertEqual(self.verdict(self.jbad,'6.6.1.1'),'PASS')
    def test_j_version_gate(self):
        self.assertEqual(self.verdict(self.j,'6.18',self.samples[self.j].replace('23.2R1.13','24.1R1.1')),'UNKNOWN')
    def test_j_conflicting_default(self):
        t=self.samples[self.j]+'\nset system time-zone UTC\nset system time-zone Europe/Paris\n'
        self.assertEqual(self.verdict(self.j,'6.18',t),'UNKNOWN')
    def test_j_inheritance(self):
        t=self.samples[self.j]+'\nset groups G system services telnet\nset apply-groups G\n'
        self.assertEqual(self.verdict(self.j,'6.10.6',t),'UNKNOWN')
    def test_j_routing_instance(self):
        t=self.samples[self.j]+'\nset routing-instances R instance-type virtual-router\n'
        self.assertEqual(self.verdict(self.j,'6.18',t),'UNKNOWN')
    def test_j_deactivate(self):
        t=self.samples[self.j]+'\ndeactivate system services ssh\n'
        self.assertEqual(self.verdict(self.j,'6.18',t),'UNKNOWN')
    def test_service_enabled(self):
        t=self.samples[self.j]+'\nset system services telnet\n'
        self.assertEqual(self.verdict(self.j,'6.10.6',t),'FAIL')
    def test_rest_applicability(self):
        self.assertEqual(self.verdict(self.j,'6.10.5.2'),'NA')
        t=self.samples[self.j]+'\nset system services rest http\n'
        self.assertNotEqual(self.verdict(self.j,'6.10.5.2',t),'NA')
    def test_snmp_community(self):
        t=self.samples[self.j]+'\nset snmp community private authorization read-write\n'
        self.assertEqual(self.verdict(self.j,'5.5',t),'FAIL')
    def test_j_missing_algorithm(self):
        t=self.samples[self.j]+'\nset snmp v3 usm local-engine user second authentication-sha authentication-password REDACTED\n'
        self.assertEqual(self.verdict(self.j,'5.6',t),'UNKNOWN')
    def test_f_version_gate(self):
        self.assertEqual(self.verdict(self.f,'7.1.1',self.samples[self.f].replace('7.4.3','7.4.4')),'UNKNOWN')
    def test_f_vdom_gate(self):
        self.assertEqual(self.verdict(self.f,'7.1.1',self.samples[self.f].replace('vdom=0','vdom=1')),'UNKNOWN')
    def test_f_unset(self):
        t=self.samples[self.f]+'\nconfig log eventfilter\n unset event\nend\n'
        self.assertEqual(self.verdict(self.f,'7.1.1',t),'UNKNOWN')
    def test_f_conflicting_value(self):
        t=self.samples[self.f]+'\nconfig log eventfilter\n set event enable\n set event disable\nend\n'
        self.assertEqual(self.verdict(self.f,'7.1.1',t),'UNKNOWN')
    def test_f_explicit_violation(self):
        t=self.samples[self.f]+'\nconfig log eventfilter\n set event disable\nend\n'
        self.assertEqual(self.verdict(self.f,'7.1.1',t),'FAIL')
    def test_f_zone_default(self):
        t=self.samples[self.f]+'\nconfig system zone\n edit Z\n set interface lan\n next\nend\n'
        r=self.run_case(self.f,t)[F+'1.2']
        self.assertEqual(r['verdict'],'PASS');self.assertEqual(r['evidence_defaults'][0]['value'],'deny')
    def test_f_zone_empty(self):
        self.assertEqual(self.verdict(self.f,'1.2'),'NA')
    def test_f_password_default(self):
        self.assertEqual(self.verdict(self.fbad,'2.2.1'),'FAIL')
    def test_f_accept_log_default(self):
        t=self.samples[self.f].replace('        set logtraffic all\n','')
        self.assertEqual(self.verdict(self.f,'3.4',t),'FAIL')
    def test_f_missing_interface_allowaccess(self):
        t=self.samples[self.f].replace('        set allowaccess ping https ssh\n','')
        self.assertEqual(self.verdict(self.f,'2.4.5',t),'UNKNOWN')
    def test_f_insecure_ipv6(self):
        t=self.samples[self.f].replace('        set allowaccess ping https ssh\n','        set allowaccess ping https ssh\n        config ipv6\n            set ip6-allowaccess telnet\n        end\n')
        self.assertEqual(self.verdict(self.f,'2.4.5',t),'UNKNOWN')
    def test_f_no_admin_inventory(self):
        self.assertEqual(self.verdict(self.f,'2.4.1',scopes=[]),'UNKNOWN')
    def test_f_disabled_snmp_user(self):
        t=self.samples[self.f].replace('        set auth-pwd ENC REDACTED','        set status disable\n        set auth-pwd ENC REDACTED')
        self.assertEqual(self.verdict(self.f,'2.3.1',t),'UNKNOWN')
    def test_f_empty_v3(self):
        t=self.samples[self.f].replace('    edit "nmsuser"\n        set auth-pwd ENC REDACTED\n    next\n','')
        self.assertEqual(self.verdict(self.f,'2.3.1',t),'UNKNOWN')
    def test_diagnostic_only_unchanged(self):
        for k,ids in [(self.j,['2.1','4.1.3','6.9.1']),(self.f,['3.3'])]:
            for i in ids:self.assertEqual(self.verdict(k,i),'UNKNOWN')
if __name__=='__main__':unittest.main()
