import unittest
from copy import deepcopy
from cisco_defaults.context import build_context
from cisco_defaults.registry import Registry
from cisco_defaults.textual_resolver import observe_textual

class TestTextualResolver(unittest.TestCase):
    def setUp(self):
        self.ir={'device':{'software_version':'15.4'},'system':{'identity':{'hostname':'LAB'},'logging':{'console_severity':'critical','trap_severity':'informational'},'snmp':{'communities':[{'access':'ro'},{'access':'rw'},{}]}},'routing':{'interface_authentication':[{'interface':'Gi0/0','protocol':'rip','authentication':{'method':'message_digest','algorithm':'md5'}},{'interface':'Gi0/1','protocol':'rip','authentication':{}}]}}
        self.reg=Registry()
    def obs(self,cid,**kw): return observe_textual(cid,self.ir,build_context(self.ir),registry=self.reg,**kw)
    def test_hostname(self): self.assertEqual(self.obs('2.1.1.1.1').effective_value,'LAB')
    def test_console(self): self.assertEqual(self.obs('2.2.3').effective_value,'critical')
    def test_trap(self): self.assertEqual(self.obs('2.2.5').effective_value,'informational')
    def test_missing(self):
        del self.ir['system']['logging']['trap_severity']; r=self.obs('2.2.5'); self.assertEqual(r.status,'DEFAULT_BLOCKED'); self.assertIsNone(r.effective_value)
    def test_conflict(self): self.assertEqual(self.obs('2.2.3',observed='debugging').status,'CONFLICT')
    def test_operational(self):
        del self.ir['system']['logging']['trap_severity']; self.assertEqual(self.obs('2.2.5',observed='warnings').effective_value,'warnings')
    def test_invalid(self):
        self.ir['system']['logging']['trap_severity']=6; self.assertEqual(self.obs('2.2.5').status,'UNKNOWN')
    def test_snmp_ro(self): self.assertEqual(self.obs('1.5.4',scope=0).effective_value,'ro')
    def test_snmp_rw(self): self.assertEqual(self.obs('1.5.4',scope=1).effective_value,'rw')
    def test_snmp_missing(self): self.assertEqual(self.obs('1.5.4',scope=2).status,'DEFAULT_BLOCKED')
    def test_snmp_unknown(self):
        self.ir['system']['snmp']['communities'][0]['access']='unknown'; self.assertEqual(self.obs('1.5.4',scope=0).status,'UNKNOWN')
    def test_snmp_scope(self): self.assertEqual(self.obs('1.5.4').status,'DEFERRED_SCOPE')
    def test_snmp_bad_index(self): self.assertEqual(self.obs('1.5.4',scope=True).status,'UNKNOWN')
    def test_rip_md5(self): self.assertEqual(self.obs('3.3.3.5',scope='Gi0/0').effective_value,'md5')
    def test_rip_missing(self): self.assertEqual(self.obs('3.3.3.5',scope='Gi0/1').status,'DEFAULT_BLOCKED')
    def test_rip_removed(self):
        self.ir['routing']['interface_authentication'][0]['authentication']['mode_setting']='removed'; self.assertEqual(self.obs('3.3.3.5',scope='Gi0/0').status,'DEFERRED_SCOPE')
    def test_rip_duplicate(self):
        self.ir['routing']['interface_authentication'].append(deepcopy(self.ir['routing']['interface_authentication'][0])); self.assertEqual(self.obs('3.3.3.5',scope='Gi0/0').status,'DEFERRED_SCOPE')
    def test_ssh_compatibility_not_injected(self): self.assertIsNone(self.obs('2.1.1.2').candidate_default)
    def test_all_text_and_no_mutation(self):
        old=deepcopy(self.ir); ids=[i for i in self.reg.ids() if type(self.reg.get(i)['candidate_default']) is str]; self.assertEqual(len(ids),42)
        for i in ids: self.assertFalse(self.obs(i).automatic_application)
        self.assertEqual(self.ir,old)
    def test_non_text_rejected(self):
        with self.assertRaises(ValueError): self.obs('2.1.1.1.4')
