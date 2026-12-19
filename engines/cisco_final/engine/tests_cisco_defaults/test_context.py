import unittest
from copy import deepcopy
from cisco_defaults.context import build_context

class TestContext(unittest.TestCase):
    def setUp(self):
        self.ir={'device':{'software_version':'15.4'},'system':{'management':{'lines':[{'name':'con 0'}]}},'interfaces':[{'name':'Gi0/0'}],'routing':{'ospf':[{}]}}
    def test_partial_default(self):
        self.assertEqual(build_context(self.ir).configuration_scope,'PARTIAL')
    def test_complete_not_verified(self):
        c=build_context(self.ir,partial_config=False); self.assertFalse(c.completeness_verified); self.assertEqual(c.configuration_scope,'COMPLETE_DECLARED')
    def test_version_not_os_attestation(self):
        c=build_context(self.ir); self.assertTrue(c.ios15_version_candidate); self.assertIsNone(c.os_family_attested)
    def test_wrong_version(self):
        self.ir['device']['software_version']='150'; self.assertFalse(build_context(self.ir).ios15_version_candidate)
    def test_unknown_platform(self):
        self.assertIsNone(build_context(self.ir).platform)
    def test_no_aux_inference(self):
        self.assertIsNone(build_context(self.ir,partial_config=False).aux_present)
    def test_inventory(self):
        c=build_context(self.ir,operational_evidence={'line_inventory':{'source':'operator_verified_show_line','aux_present':False,'tty_present':True}}); self.assertIs(c.aux_present,False); self.assertIs(c.tty_present,True)
    def test_inventory_conflict(self):
        self.ir['system']['management']['lines'].append({'name':'aux 0'}); c=build_context(self.ir,operational_evidence={'line_inventory':{'source':'operator_verified_show_line','aux_present':False,'tty_present':True}}); self.assertIsNone(c.aux_present); self.assertIn('aux_inventory_conflict',c.conflicts)
    def test_usage_false_preserved(self):
        c=build_context(self.ir,operational_evidence={'tftp_in_use':False}); self.assertIs(c.tftp_in_use,False); self.assertIsNone(c.snmp_in_use)
    def test_scope_conflict(self):
        self.assertIn('urpf_scope_not_fully_observed',build_context(self.ir,operational_evidence={'urpf_interfaces':['Gi0/1']}).conflicts)
    def test_empty_scope_rejected(self):
        with self.assertRaises(ValueError): build_context(self.ir,operational_evidence={'urpf_interfaces':[]})
    def test_no_mutation_or_activation(self):
        before=deepcopy(self.ir); c=build_context(self.ir); self.assertEqual(before,self.ir); self.assertFalse(c.automatic_application); self.assertEqual(c.observed_protocols,('ospf',))
    def test_invalid_scope(self):
        with self.assertRaises(ValueError): build_context(self.ir,partial_config='false')
