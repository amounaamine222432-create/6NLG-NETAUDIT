import unittest
from copy import deepcopy
from cisco_defaults.context import build_context
from cisco_defaults.applicability_resolver import resolve_all
from cisco_defaults.registry import Registry

class TestApplicability(unittest.TestCase):
    def run_rules(self, ir=None, ev=None, verified=None, approved=(), complete=False):
        ir={} if ir is None else ir
        return resolve_all(ir,build_context(ir,partial_config=not complete,operational_evidence=ev),verified_scope=verified,approved_exceptions=approved)
    def status(self,cid,**kw): return self.run_rules(**kw)[cid].status
    def test_coverage(self): self.assertEqual(set(self.run_rules()),set(Registry().ids()))
    def test_no_activation(self): self.assertTrue(all(not r.automatic_application for r in self.run_rules().values()))
    def test_baseline(self): self.assertEqual(self.status('1.3.1'),'APPLICABLE')
    def test_complete_not_absence(self): self.assertEqual(self.status('3.3.4.1',complete=True),'UNDETERMINED')
    def test_bgp_present(self): self.assertEqual(self.status('3.3.4.1',ir={'routing':{'bgp':[{}]}}),'APPLICABLE')
    def test_bgp_absent_approved(self): self.assertEqual(self.status('3.3.4.1',verified={'bgp':False},approved=['3.3.4.1']),'NOT_APPLICABLE')
    def test_absence_no_approval(self): self.assertEqual(self.status('3.3.4.1',verified={'bgp':False}),'UNDETERMINED')
    def test_approval_no_proof(self): self.assertEqual(self.status('3.3.4.1',approved=['3.3.4.1']),'UNDETERMINED')
    def test_bgp_conflict(self): self.assertEqual(self.status('3.3.4.1',ir={'routing':{'bgp':[{}]}},verified={'bgp':False},approved=['3.3.4.1']),'CONFLICT')
    def test_named_classic_distinction(self):
        r=self.run_rules(ir={'routing':{'eigrp':[{'mode':'named'}]}}); self.assertEqual(r['3.3.1.6'].status,'APPLICABLE'); self.assertEqual(r['3.3.1.8'].status,'UNDETERMINED')
    def test_rip_not_v2(self): self.assertEqual(self.status('3.3.3.5',ir={'routing':{'rip':[{}]}}),'UNDETERMINED')
    def test_ripv2(self): self.assertEqual(self.status('3.3.3.5',ir={'routing':{'rip':[{'interface_settings':[{'send_versions':[2]}]}]}}),'APPLICABLE')
    def test_aux_unknown(self): self.assertEqual(self.status('1.2.6',complete=True),'UNDETERMINED')
    def test_aux_verified(self): self.assertEqual(self.status('1.2.6',verified={'aux':False},approved=['1.2.6']),'NOT_APPLICABLE')
    def test_snmp_hidden_users(self): self.assertEqual(self.status('1.5.10',complete=True),'UNDETERMINED')
    def test_snmp_required(self): self.assertEqual(self.status('1.5.1',ev={'snmp_in_use':True},verified={'snmp_required':True},approved=['1.5.1']),'NOT_APPLICABLE')
    def test_tftp_unknown(self): self.assertEqual(self.status('2.4.4'),'UNDETERMINED')
    def test_tftp_used(self): self.assertEqual(self.status('2.4.4',ev={'tftp_in_use':True}),'APPLICABLE')
    def test_urpf_unknown(self): self.assertEqual(self.status('3.1.4'),'UNDETERMINED')
    def test_invalid_approval(self):
        with self.assertRaises(ValueError): self.run_rules(approved=['1.3.1'])
    def test_invalid_scope(self):
        with self.assertRaises(ValueError): self.run_rules(verified={'bgp':0})
    def test_no_mutation(self):
        ir={'routing':{'ospf':[{}]}}; original=deepcopy(ir); self.run_rules(ir=ir); self.assertEqual(ir,original)
