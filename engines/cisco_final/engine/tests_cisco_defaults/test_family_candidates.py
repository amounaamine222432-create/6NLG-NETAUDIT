import unittest,json
from copy import deepcopy
from datetime import datetime,timezone
from tests_cisco_defaults.test_aaa_candidate import canonical
from cisco_defaults.family_candidates import evaluate_family_candidates,evaluate_all_candidates,FAMILIES
from audit_engine.cis90_all import evaluate_cis90

class FamilyCandidateTests(unittest.TestCase):
    def setUp(self): self.ir=canonical(); self.s=self.ir['system']
    def rows(self,**kw): return {r['cis_id']:r for r in evaluate_family_candidates(self.ir,**kw)['controls']}
    def check(self,cid,v,**kw): self.assertEqual(self.rows(**kw)[cid]['candidate_verdict'],v)
    def test_all(self): self.assertEqual(len(evaluate_all_candidates(self.ir)['controls']),87)
    def test_remaining(self): self.assertEqual(len(self.rows()),76)
    def test_baseline(self):
        old={r['cis_id']:r['status'] for r in evaluate_cis90(self.ir,partial_config=False)['automated']}
        self.assertTrue(all(r['retained_verdict']==old[c] for c,r in self.rows(partial_config=False).items()))
    def test_immutable(self):
        old=deepcopy(self.ir); json.dumps(evaluate_all_candidates(self.ir)); self.assertEqual(self.ir,old)
    def test_no_activation(self): self.assertFalse(evaluate_all_candidates(self.ir)['automatic_application'])
    def test_invalid_inventory(self):
        with self.assertRaises(ValueError): self.rows(verified_inventory=['bad'])
    def test_default_blocked(self): self.check('2.1.5','UNKNOWN',partial_config=False)
    def test_timeout_pass(self):
        self.s['management']['lines']=[{'name':'con 0','idle_timeout_seconds':600}]; self.check('1.2.7','PASS',verified_inventory=['1.2.7'])
    def test_timeout_unknown(self):
        self.s['management']['lines']=[{'name':'con 0','idle_timeout_seconds':600}]; self.check('1.2.7','UNKNOWN')
    def test_timeout_zero(self):
        self.s['management']['lines']=[{'name':'con 0','idle_timeout_seconds':0}]; self.check('1.2.7','FAIL')
    def test_aux_na(self): self.check('1.2.6','NOT_APPLICABLE',verified_scope={'aux':False},approved_exceptions=['1.2.6'])
    def test_aux_conflict(self):
        self.s['management']['lines']=[{'name':'aux 0','idle_timeout_seconds':900}]; self.check('1.2.6','UNKNOWN',verified_scope={'aux':False},approved_exceptions=['1.2.6'])
    def test_banner_pass(self):
        self.s['identity']['banners']=[{'type':'login','text_present':True}]; self.check('1.3.2','PASS')
    def test_banner_fail(self):
        self.s['identity']['banners']=[{'type':'login','text_present':False}]; self.check('1.3.2','FAIL')
    def test_banner_absent(self): self.check('1.3.2','UNKNOWN',partial_config=False)
    def test_password_pass(self):
        self.s['aaa']['enable_secret_configured']=True; self.check('1.4.1','PASS')
    def test_password_fail(self):
        self.s['ip_services']['password_encryption_service']=False; self.check('1.4.2','FAIL')
    def test_snmp_ro(self):
        self.s['snmp']['communities']=[{'access':'ro'}]; self.check('1.5.4','PASS',verified_inventory=['1.5.4'])
    def test_snmp_rw(self):
        self.s['snmp']['communities']=[{'access':'rw'}]; self.check('1.5.4','FAIL')
    def test_snmp_unknown(self):
        self.s['snmp']['communities']=[{}]; self.check('1.5.4','UNKNOWN',verified_inventory=['1.5.4'])
    def test_snmp_user_absent(self): self.check('1.5.10','UNKNOWN',partial_config=False)
    def test_ssh_timeout(self):
        self.s['management']['ssh']['timeout_seconds']=120; self.check('2.1.1.1.4','FAIL')
    def test_ssh_retries(self):
        self.s['management']['ssh']['authentication_retries']=3; self.check('2.1.1.1.5','PASS')
    def test_operational_conflict(self):
        self.s['identity']['hostname']='LAB'; self.s['management']['ssh']['timeout_seconds']=60; now=datetime.now(timezone.utc)
        self.check('2.1.1.1.4','UNKNOWN',outputs={'show version':'LAB uptime is 1 day','show ip ssh':'Authentication timeout: 120 secs'},collected_at=now,now=now)
    def test_logging_pass(self):
        self.s['logging']['console_severity']='critical'; self.check('2.2.3','PASS')
    def test_logging_fail(self):
        self.s['logging']['console_severity']='debugging'; self.check('2.2.3','FAIL')
    def test_ntp_missing_reference(self):
        self.s['ntp']['servers']=[{'address':'192.0.2.1','authentication_key_id':10}]; self.check('2.3.1.4','UNKNOWN'); self.check('2.3.1.4','FAIL',verified_inventory=['2.3.1.4'])
    def test_ntp_reference(self):
        self.s['ntp']['servers']=[{'address':'192.0.2.1','authentication_key_id':10}]; self.s['ntp']['authentication_keys']=[{'key_id':10,'algorithm':'md5','secret_configured':True}]; self.check('2.3.1.4','PASS',verified_inventory=['2.3.1.4'])
    def test_source_missing(self):
        self.s['ntp']['source_interface']='Loopback0'; self.check('2.4.3','UNKNOWN'); self.check('2.4.3','FAIL',verified_inventory=['2.4.3'])
    def test_tftp_na(self): self.check('2.4.4','NOT_APPLICABLE',verified_scope={'tftp':False},approved_exceptions=['2.4.4'])
    def test_tunnel(self):
        self.ir['interfaces']=[{'name':'Tunnel0','kind':'tunnel'}]; self.check('3.1.3','FAIL')
    def test_tunnel_absence(self): self.check('3.1.3','UNKNOWN',partial_config=False); self.check('3.1.3','PASS',verified_inventory=['3.1.3'])
    def test_bgp_na(self): self.check('3.3.4.1','NOT_APPLICABLE',verified_scope={'bgp':False},approved_exceptions=['3.3.4.1'])
    def test_bgp_unknown(self): self.check('3.3.4.1','UNKNOWN',partial_config=False)
    def test_bgp_local(self):
        self.ir['routing']['bgp']=[{'local_as':65000,'neighbors':[{'peer':'192.0.2.2','authentication':{'secret_configured':True}}]}]; self.check('3.3.4.1','PASS',verified_inventory=['3.3.4.1'])

def make_family_test(name,ids):
    def test(self): self.assertEqual(set(self.rows(family=name)),set(ids))
    return test
for name,ids in FAMILIES.items(): setattr(FamilyCandidateTests,'test_family_'+name,make_family_test(name,ids))
