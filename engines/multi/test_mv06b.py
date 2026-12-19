import copy,json,unittest
from pathlib import Path
from mv06b import evaluate,digest,J
from mv06a import evaluate as a
from mv05cd import evaluate as cd
ROOT=Path(__file__).resolve().parent
P=json.loads((ROOT/'profiles_mv06b.json').read_text())
C=json.loads((ROOT/'lab_profiles_cd.json').read_text())
A=json.loads((ROOT/'profiles_mv06a.json').read_text())
N='juniper-junos-compliant'; W='juniper-junos-noncompliant'
class MV06B(unittest.TestCase):
    def cfg(self,name=N,enriched=False):
        if enriched:
            p=P[name]['enriched'];return (ROOT/'samples_mv06b'/(name+'.txt')).read_text(),copy.deepcopy(p['cd']),copy.deepcopy(p['mv06b'])
        return (ROOT/'samples/juniper-junos'/(name+'.txt')).read_text(),copy.deepcopy(C[name]),copy.deepcopy(P[name]['original'])
    def eval(self,name=N,enriched=False,append='',replace=None,scope=None,oob=None):
        t,c,p=self.cfg(name,enriched)
        if replace:t=t.replace(*replace)
        t+=append;c['sha256']=c['ab']['sha256']=p['sha256']=digest(t)
        if scope is not None:p['scopes']=scope
        if oob is not None:p['oob_interfaces']=oob
        return {r['id'][len(J):]:r for r in evaluate(t,c,p)[2]}
    def v(self,i,*args,**kwargs):return self.eval(*args,**kwargs)[i]['verdict']
    def test_strict_original(self):
        for n in (N,W):
            t,c,p=self.cfg(n);self.assertEqual(evaluate(t),cd(t))
    def test_strict_enriched(self):
        for n in (N,W):
            t,c,p=self.cfg(n,True);self.assertEqual(evaluate(t),cd(t))
    def test_cd_without_b(self):
        t,c,p=self.cfg();self.assertEqual(evaluate(t,c),cd(t,c))
    def test_ir_diagnostics(self):
        for n in (N,W):
            for e in (True,False):
                t,c,p=self.cfg(n,e);self.assertEqual(evaluate(t,c,p)[:2],cd(t,c)[:2])
    def test_existing_rows(self):
        for n in (N,W):
            for e in (True,False):
                t,c,p=self.cfg(n,e)
                for x,y in zip(cd(t,c)[2],evaluate(t,c,p)[2]):
                    if x['verdict']!='UNKNOWN':self.assertEqual(x,y)
    def test_fortinet(self):
        for name,p in A.items():
            t=(ROOT/'samples/fortigate'/(name+'.txt')).read_text()
            self.assertEqual(evaluate(t,C[name],fortinet_profile=p['original']),a(t,C[name],p['original']))
            e=(ROOT/'samples_mv06a'/(name+'.txt')).read_text()
            self.assertEqual(evaluate(e,p['enriched']['cd'],fortinet_profile=p['enriched']['mv06a']),a(e,p['enriched']['cd'],p['enriched']['mv06a']))
    def test_wrong_hash(self):
        t,c,p=self.cfg();p['sha256']='0'*64
        with self.assertRaises(ValueError):evaluate(t,c,p)
    def test_wrong_scope(self):
        t,c,p=self.cfg();p['scopes']=['mixed']
        with self.assertRaises(ValueError):evaluate(t,c,p)
    def test_wrong_mode(self):
        t,c,p=self.cfg();p['mode']='STRICT'
        with self.assertRaises(ValueError):evaluate(t,c,p)
    def test_no_scope(self):self.assertEqual(self.v('6.15',scope=[]),'UNKNOWN')
    def test_deactivate(self):self.assertEqual(self.v('6.15',append='deactivate system services ssh\n'),'UNKNOWN')
    def test_inheritance(self):self.assertEqual(self.v('6.15',append='set apply-groups G\n'),'UNKNOWN')
    def test_interface_range(self):self.assertEqual(self.v('6.15',append='set interfaces interface-range R member ge-0/0/0\n'),'UNKNOWN')
    def test_version(self):self.assertEqual(self.v('6.15',replace=('23.2R1.13','23.3R1.1')),'UNKNOWN')
    def test_duplicate_version(self):self.assertEqual(self.v('6.15',append='set version 23.2R1.13\n'),'UNKNOWN')
    def test_proxy_default(self):self.assertEqual(self.v('3.5'),'PASS')
    def test_proxy_configured(self):self.assertNotEqual(self.v('3.5',append='set security nat proxy-arp interface ge-0/0/0.0 address 192.0.2.1/32\n'),'PASS')
    def test_echo_default(self):
        r=self.eval()['6.15'];self.assertEqual(r['verdict'],'FAIL');self.assertIn('juniper.net',r['evidence_source'])
    def test_echo_explicit(self):self.assertEqual(self.v('6.15',enriched=True),'PASS')
    def test_no_vrrp(self):self.assertEqual(self.v('3.2.1'),'NA')
    def test_vrrp_present(self):self.assertNotEqual(self.v('3.2.1',append='set interfaces fxp0 unit 0 family inet address 192.0.2.5/24 vrrp-group 1 virtual-address 192.0.2.10\n'),'NA')
    def test_bgp_present(self):self.assertNotEqual(self.v('4.1.3',name=W),'NA')
    def test_bfd_present(self):self.assertNotEqual(self.v('4.6.1',append='set protocols ospf area 0.0.0.0 interface fxp0.0 bfd-liveness-detection minimum-interval 100\n'),'NA')
    def test_oob_scope(self):self.assertEqual(self.v('5.9',oob=[]),'UNKNOWN')
    def test_oob_address(self):self.assertEqual(self.v('5.8',replace=('set snmp interface fxp0.0','set snmp interface fxp1.0')),'UNKNOWN')
    def test_all_web_listeners(self):self.assertEqual(self.v('6.10.2.6',append='set system services web-management http\n'),'UNKNOWN')
    def test_ntp_link(self):self.assertEqual(self.v('6.7.5',enriched=True),'PASS')
    def test_ntp_missing_trust(self):self.assertEqual(self.v('6.7.5',enriched=True,replace=('set system ntp trusted-key 1','set system ntp trusted-key 2')),'FAIL')
    def test_ntp_conflicting_keys(self):self.assertEqual(self.v('6.7.5',enriched=True,append='set system ntp server 192.0.2.123 key 2\n'),'UNKNOWN')
    def test_ntp_weak_type(self):self.assertEqual(self.v('6.7.7',enriched=True,replace=('type sha256 value','type md5 value')),'FAIL')
    def test_syslog_count(self):self.assertEqual(self.v('6.12.2'),'FAIL');self.assertEqual(self.v('6.12.2',enriched=True),'PASS')
    def test_aaa_redacted(self):self.assertEqual(self.v('6.8.2'),'UNKNOWN')
    def test_aaa_source_address(self):self.assertEqual(self.v('6.8.5'),'PASS');self.assertEqual(self.v('6.8.5',replace=('source-address 198.51.100.1','source-address 198.51.100.9')),'UNKNOWN')
    def test_ssh_new_syntax(self):self.assertEqual(self.v('6.10.1.12',enriched=True),'PASS')
    def test_ssh_mixed_syntax(self):self.assertNotEqual(self.v('6.10.1.12',enriched=True,append='set system services ssh hostkey-algorithm ssh-rsa\n'),'PASS')
    def test_archive(self):self.assertEqual(self.v('6.2.1'),'FAIL');self.assertEqual(self.v('6.2.1',enriched=True),'PASS')
    def test_shell_overrides(self):self.assertEqual(self.v('6.6.5',append='set system login class OPS allow-commands "start shell"\n'),'UNKNOWN')
if __name__=='__main__':unittest.main()
