import unittest, json, copy
from datetime import datetime, timezone
from cisco_defaults.effective_resolver import EffectiveValuesResolver

class TestEffectiveResolver(unittest.TestCase):
    def setUp(self):
        self.r=EffectiveValuesResolver(); self.ir={'system':{'identity':{'hostname':'LAB'},'logging':{'enabled':False}}}
    def test_coverage(self): self.assertEqual(len(self.r.resolve(self.ir)['controls']),87)
    def test_immutable(self):
        original=copy.deepcopy(self.ir); self.r.resolve(self.ir); self.assertEqual(original,self.ir)
    def test_no_activation(self):
        out=self.r.resolve(self.ir); self.assertFalse(out['automatic_application']); self.assertTrue(all(not o['automatic_application'] for r in out['controls'].values() for o in r['observations']))
    def test_false_preserved(self): self.assertIs(self.r.resolve(self.ir)['controls']['2.2.1']['observations'][0]['effective_value'],False)
    def test_default_blocked(self): self.assertEqual(self.r.resolve(self.ir)['controls']['2.1.1.1.4']['observations'][0]['status'],'DEFAULT_BLOCKED')
    def test_scoped(self):
        self.ir['system']['management']={'lines':[{'name':'con 0','idle_timeout_seconds':0}]}; self.assertEqual(self.r.resolve(self.ir,scopes={'1.2.7':['con 0']})['controls']['1.2.7']['observations'][0]['effective_value'],0)
    def test_unknown_scope(self):
        with self.assertRaises(ValueError): self.r.resolve(self.ir,scopes={'bad':[None]})
    def test_json(self): json.dumps(self.r.resolve(self.ir))
    def test_bgp_unknown(self): self.assertEqual(self.r.resolve(self.ir)['controls']['3.3.4.1']['applicability']['status'],'UNDETERMINED')
    def test_bgp_na(self): self.assertEqual(self.r.resolve(self.ir,verified_scope={'bgp':False},approved_exceptions=['3.3.4.1'])['controls']['3.3.4.1']['applicability']['status'],'NOT_APPLICABLE')
    def test_evidence(self):
        now=datetime.now(timezone.utc); out=self.r.resolve(self.ir,outputs={'show version':'LAB uptime is 1 day','show ip ssh':'SSH Enabled - version 2.0\nAuthentication timeout: 120 secs\nAuthentication retries: 3'},collected_at=now,now=now); self.assertEqual(out['controls']['2.1.1.1.4']['observations'][0]['effective_value'],120)
    def test_conflict(self):
        now=datetime.now(timezone.utc); out=self.r.resolve(self.ir,outputs={'show version':'LAB uptime is 1 day','show logging':'Syslog logging: enabled'},collected_at=now,now=now); self.assertEqual(out['controls']['2.2.1']['observations'][0]['status'],'CONFLICT')
    def test_inheritance_dispatch(self):
        out=self.r.resolve(self.ir,inheritance_requests=[{'protocol':'aaa','scope':{'line':'con 0'},'parameter':'login'}]); self.assertEqual(len(out['inheritance']),1)
    def test_dependency_dispatch(self):
        out=self.r.resolve(self.ir,dependency_requests=[{'dependency':'source_interface','scope':{'interface':'Loopback0'}}]); self.assertEqual(len(out['dependencies']),1)
