import unittest
from dataclasses import replace
from cisco_defaults.context import AuditContext
from cisco_defaults.activation_policy import assess_default, review_inventory, APPROVED_PROFILES

class TestActivationPolicy(unittest.TestCase):
    def setUp(self):
        self.c=AuditContext('Cisco','C2901','15.4(3)M3',True,'ios','COMPLETE_DECLARED',True,(),(),(),None,None,None,None,None,())
        self.o={'cis_id':'2.1.1.1.4','status':'DEFAULT_BLOCKED','configured_value':None,'effective_value':None}
    def run_gate(self, **kw): return assess_default('2.1.1.1.4',kw.pop('context',self.c),kw.pop('observation',self.o),**kw)
    def test_inventory(self): self.assertEqual(len(review_inventory()),87)
    def test_unique(self): self.assertEqual(len({x['cis_id'] for x in review_inventory()}),87)
    def test_none_authorized(self): self.assertFalse(any(x['authorized'] for x in review_inventory()))
    def test_empty_profiles(self): self.assertEqual(APPROVED_PROFILES,())
    def test_exact_context_still_blocked(self): self.assertFalse(self.run_gate(absence_verified=True)['authorized'])
    def test_no_effective_default(self): self.assertIsNone(self.run_gate()['effective_default'])
    def test_partial(self): self.assertIn('COVERAGE_UNVERIFIED',self.run_gate(context=replace(self.c,configuration_scope='PARTIAL'))['blockers'])
    def test_platform(self): self.assertIn('PLATFORM_UNKNOWN',self.run_gate(context=replace(self.c,platform=None))['blockers'])
    def test_os(self): self.assertIn('OS_UNVERIFIED',self.run_gate(context=replace(self.c,os_family_attested='iosxe'))['blockers'])
    def test_absence(self): self.assertIn('ABSENCE_UNVERIFIED',self.run_gate()['blockers'])
    def test_conflict(self): self.assertIn('CONTEXT_CONFLICT',self.run_gate(context=replace(self.c,conflicts=('x',)))['blockers'])
    def test_zero(self): self.assertIn('VALUE_ALREADY_OBSERVED',self.run_gate(observation=dict(self.o,configured_value=0))['blockers'])
    def test_false(self): self.assertIn('VALUE_ALREADY_OBSERVED',self.run_gate(observation=dict(self.o,effective_value=False))['blockers'])
    def test_identity(self):
        with self.assertRaises(ValueError): self.run_gate(observation=dict(self.o,cis_id='1.1.1'))
    def test_invalid_attestation(self):
        with self.assertRaises(ValueError): self.run_gate(absence_verified='yes')
    def test_wrong_status(self): self.assertIn('NOT_A_DEFAULT_REQUEST',self.run_gate(observation=dict(self.o,status='CONFLICT'))['blockers'])
