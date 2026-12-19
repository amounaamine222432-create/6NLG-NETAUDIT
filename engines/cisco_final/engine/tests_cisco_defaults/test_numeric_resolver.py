import unittest
from copy import deepcopy
from cisco_defaults.context import build_context
from cisco_defaults.registry import Registry
from cisco_defaults.numeric_resolver import observe_numeric

class TestNumericResolver(unittest.TestCase):
    def setUp(self):
        self.ir={'device':{'software_version':'15.4'},'system':{'management':{'ssh':{'timeout_seconds':30,'authentication_retries':0},'lines':[{'name':'con 0','idle_timeout_seconds':0},{'name':'vty 0 4','idle_timeout_seconds':600},{'name':'aux 0'},{'name':'tty 1','idle_timeout_seconds':900}]},'aaa':{'local_users':[{'username':'lab','privilege_level':1}]}}}
        self.reg=Registry()
    def obs(self,cid,**kw): return observe_numeric(cid,self.ir,build_context(self.ir),registry=self.reg,**kw)
    def test_timeout(self): self.assertEqual(self.obs('2.1.1.1.4').effective_value,30)
    def test_zero_retries(self): self.assertEqual(self.obs('2.1.1.1.5').effective_value,0)
    def test_zero_console(self): self.assertEqual(self.obs('1.2.7',scope='con 0').effective_value,0)
    def test_vty(self): self.assertEqual(self.obs('1.2.9',scope='vty 0 4').effective_value,600)
    def test_tty(self): self.assertEqual(self.obs('1.2.8',scope='tty 1').effective_value,900)
    def test_aux_missing(self): self.assertEqual(self.obs('1.2.6',scope='aux 0').status,'DEFAULT_BLOCKED')
    def test_privilege(self): self.assertEqual(self.obs('1.2.1',scope='lab').effective_value,1)
    def test_missing_scope(self): self.assertEqual(self.obs('1.2.7').status,'DEFERRED_SCOPE')
    def test_wrong_scope(self): self.assertIn('WRONG_LINE_KIND',self.obs('1.2.7',scope='vty 0 4').blockers)
    def test_unknown_scope(self): self.assertEqual(self.obs('1.2.7',scope='con 1').status,'UNKNOWN')
    def test_duplicate_scope(self):
        self.ir['system']['management']['lines'].append({'name':'con 0'}); self.assertEqual(self.obs('1.2.7',scope='con 0').status,'UNKNOWN')
    def test_invalid_boolean(self):
        self.ir['system']['management']['ssh']['timeout_seconds']=True; self.assertEqual(self.obs('2.1.1.1.4').status,'UNKNOWN')
    def test_invalid_negative(self):
        self.ir['system']['management']['ssh']['timeout_seconds']=-1; self.assertEqual(self.obs('2.1.1.1.4').status,'UNKNOWN')
    def test_operational_conflict(self): self.assertEqual(self.obs('2.1.1.1.4',observed=120).status,'CONFLICT')
    def test_operational_zero(self): self.assertEqual(self.obs('1.2.6',scope='aux 0',observed=0).effective_value,0)
    def test_operational_required(self): self.assertIn('OPERATIONAL_EVIDENCE_REQUIRED',self.obs('1.2.10',scope='vty 0 4').blockers)
    def test_complete_still_blocked(self):
        del self.ir['system']['management']['ssh']['timeout_seconds']; r=observe_numeric('2.1.1.1.4',self.ir,build_context(self.ir,partial_config=False),registry=self.reg); self.assertIsNone(r.effective_value); self.assertIn('COMPLETENESS_UNVERIFIED',r.blockers)
    def test_no_mutation_and_all_candidates(self):
        old=deepcopy(self.ir); ids=[i for i in self.reg.ids() if type(self.reg.get(i)['candidate_default']) is int]; self.assertEqual(len(ids),8)
        for i in ids: self.assertFalse(self.obs(i).automatic_application)
        self.assertEqual(old,self.ir)
    def test_invalid_operational(self):
        with self.assertRaises(ValueError): self.obs('2.1.1.1.4',observed=False)
    def test_privilege_explicit_required(self):
        del self.ir['system']['aaa']['local_users'][0]['privilege_level']; self.assertIn('EXPLICIT_CONFIGURATION_CRITERION',self.obs('1.2.1',scope='lab').blockers)
