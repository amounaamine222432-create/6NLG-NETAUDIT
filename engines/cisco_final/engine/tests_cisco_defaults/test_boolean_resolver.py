import unittest
from copy import deepcopy
from cisco_defaults.context import build_context
from cisco_defaults.registry import Registry
from cisco_defaults.boolean_resolver import observe_boolean, SCALAR_IDS

class TestBooleanResolver(unittest.TestCase):
    def setUp(self):
        self.ir={'device':{'software_version':'15.4'},'system':{'logging':{'enabled':False}}}
        self.ctx=build_context(self.ir)
        self.reg=Registry()
    def obs(self, cid='2.2.1', **kw):
        return observe_boolean(cid,self.ir,self.ctx,registry=self.reg,**kw)
    def test_false_preserved(self): self.assertIs(self.obs().effective_value,False)
    def test_true_preserved(self):
        self.ir['system']['logging']['enabled']=True
        self.assertIs(self.obs().effective_value,True)
    def test_missing_blocked(self):
        r=self.obs('2.1.6'); self.assertIsNone(r.effective_value); self.assertIn('PARTIAL_CONFIG',r.blockers)
    def test_complete_still_blocked(self):
        self.ctx=build_context(self.ir,partial_config=False,os_family_attested='ios')
        r=self.obs('2.1.6'); self.assertIn('COMPLETENESS_UNVERIFIED',r.blockers); self.assertIsNone(r.effective_value)
    def test_conflict(self): self.assertEqual(self.obs(observed=True).status,'CONFLICT')
    def test_operational_false(self): self.assertIs(self.obs('2.1.6',observed=False).effective_value,False)
    def test_invalid_type(self):
        self.ir['system']['logging']['enabled']=0; self.assertEqual(self.obs().status,'UNKNOWN')
    def test_invalid_operational(self):
        with self.assertRaises(ValueError): self.obs(observed=1)
    def test_deferred_collection(self): self.assertEqual(self.obs('1.1.7').status,'DEFERRED_SCOPE')
    def test_deferred_line(self): self.assertEqual(self.obs('1.2.3').status,'DEFERRED_SCOPE')
    def test_numeric_rejected(self):
        with self.assertRaises(ValueError): self.obs('1.2.7')
    def test_unknown_rule(self):
        with self.assertRaises(KeyError): self.obs('999')
    def test_no_mutation(self):
        old=deepcopy(self.ir); self.obs(); self.assertEqual(old,self.ir)
    def test_all_boolean_candidates(self):
        ids=[i for i in self.reg.ids() if type(self.reg.get(i)['candidate_default']) is bool]
        self.assertEqual(len(ids),18); self.assertEqual(len(SCALAR_IDS),12)
        for i in ids: self.assertFalse(self.obs(i).automatic_application)
    def test_invalid_structure(self):
        self.ir['system']['logging']=[]; self.assertEqual(self.obs().status,'UNKNOWN')
