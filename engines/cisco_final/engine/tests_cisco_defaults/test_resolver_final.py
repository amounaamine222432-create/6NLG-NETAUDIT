import unittest
from copy import deepcopy
from datetime import datetime,timezone
from tests_cisco_defaults.test_aaa_candidate import canonical
import tests_cisco_defaults.test_final_engine as fixture
from cisco_defaults.resolver_final import resolve_final

class ResolverFinalTests(unittest.TestCase):
    def setUp(self): self.ir=canonical()
    def row(self,cid,**kw): return resolve_final(self.ir,**kw)['controls'][cid]['observations'][0]
    def test_coverage(self):
        before=deepcopy(self.ir); r=resolve_final(self.ir); self.assertEqual(len(r['controls']),87); self.assertEqual(before,self.ir); self.assertFalse(r['verdict_changes_authorized'])
    def test_domain(self):
        self.ir['system']['identity']['domain_name']='lab.example'; self.assertEqual(self.row('2.1.1.1.2')['effective_value'],'lab.example')
    def test_boolean(self):
        self.ir['system']['aaa']['enabled']=False; self.assertIs(self.row('1.1.1')['effective_value'],False)
    def test_scope(self):
        self.ir['system']['management']['lines']=[dict(name='vty 0 4',idle_timeout_seconds=300)]; self.assertEqual(self.row('1.2.9')['effective_value'],300)
    def test_overlap(self):
        self.ir['system']['management']['lines']=[dict(name='vty 0 4',idle_timeout_seconds=300),dict(name='vty 2 5',idle_timeout_seconds=600)]; self.assertEqual(self.row('1.2.9')['status'],'CONFLICT')
    def test_no_default(self): self.assertEqual(self.row('2.1.1.1.4',partial_config=False)['status'],'DEFAULT_BLOCKED')
    def test_approval(self):
        f=fixture.FinalTests(); f.setUp(); self.ir=f.ir; self.ir['system']['management']['ssh']['version']=2; d=f.default('2.1.1.1.4'); a=f.att(['2.1.1.1.4']); self.assertEqual(self.row('2.1.1.1.4',partial_config=False,attestation=a,defaults=d)['effective_value'],120); self.assertEqual(self.row('2.1.1.1.4',attestation=a,defaults=d)['status'],'DEFAULT_BLOCKED')
    def test_operational_conflict(self):
        f=fixture.FinalTests(); f.setUp(); self.ir=f.ir; self.ir['system']['management']['ssh']['timeout_seconds']=30; self.assertEqual(self.row('2.1.1.1.4',operational=f.op())['status'],'CONFLICT')
    def test_operational_version(self):
        f=fixture.FinalTests(); f.setUp(); self.ir=f.ir; self.assertEqual(self.row('2.1.1.2',operational=f.op())['effective_value'],'2')
    def test_bad_host(self):
        f=fixture.FinalTests(); f.setUp(); self.ir=f.ir; self.assertEqual(self.row('2.1.1.2',operational=f.op(host='OTHER'))['status'],'UNKNOWN')
