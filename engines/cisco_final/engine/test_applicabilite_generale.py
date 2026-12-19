import unittest
from cisco_defaults.applicability_resolver import CONDITIONAL, resolve_all
from cisco_defaults.registry import Registry
from cisco_defaults.context import build_context
from validation_applicabilite import check_na, ROUTING

# Explicit scope cases, separate from the implementation's mapping.
SCOPES={**{f'3.3.1.{i}':('eigrp' if i<=3 else 'eigrp_named' if i<=7 else 'eigrp_classic',False) for i in range(1,10)},**{f'3.3.2.{i}':('ospf',False) for i in range(1,3)},**{f'3.3.3.{i}':('ripv2',False) for i in range(1,6)},'3.3.4.1':('bgp',False),'1.1.5':('tty',False),'1.2.8':('tty',False),**{k:('aux',False) for k in ('1.2.3','1.2.6','1.2.11')},**{f'1.5.{i}':('snmp_disabled',True) for i in range(5,11)},'1.5.1':('snmp_required',True),'2.4.2':('aaa_remote',False),'2.4.4':('tftp',False),'3.1.4':('urpf',False)}
class ApplicabilityGeneral(unittest.TestCase):
    def get(self,ir=None,**kw):
        ir=ir or {};return resolve_all(ir,build_context(ir),**kw)
    def test_all_87(self):
        rows=self.get();self.assertEqual(len(rows),87);self.assertEqual(set(SCOPES),CONDITIONAL)
        baseline=set(Registry().ids())-set(SCOPES);self.assertEqual(len(baseline),55)
        for cid in baseline:
            with self.subTest(cid=cid):self.assertEqual(rows[cid].status,'APPLICABLE')
    def test_all_32_scope_requirements(self):
        for cid,(scope,value) in SCOPES.items():
            with self.subTest(cid=cid):
                self.assertNotEqual(self.get(approved_exceptions=[cid])[cid].status,'NOT_APPLICABLE')
                self.assertNotEqual(self.get(verified_scope={scope:value})[cid].status,'NOT_APPLICABLE')
                self.assertEqual(self.get(verified_scope={scope:value},approved_exceptions=[cid])[cid].status,'NOT_APPLICABLE')
                self.assertFalse(self.get(verified_scope={scope:value},approved_exceptions=[cid])[cid].automatic_application)
    def test_all_17_conditional_na_guards(self):
        for cid,proto in ROUTING.items():
            with self.subTest(cid=cid):
                row={'cis_id':cid,'status':'UNKNOWN','conditional_status':'NOT_APPLICABLE','applicability':'UNDETERMINED','conditional_only':True,'conditional_source':'CIS','assumptions':['running-config déclaré complet','couverture du parsing et de l’IR supposée exhaustive','inventaire des protocoles exhaustif']}
                report={'partial_config':False,'completeness_declared':True}
                self.assertEqual(check_na(row,report,{},'hostname R\n')[0],'CONDITIONAL_NA')
                self.assertIn('PROTOCOL_SEEN_IN_RAW_CFG',check_na(row,report,{},f'router {proto} 1\n')[1])
                self.assertIn('PROTOCOL_SEEN_IN_IR',check_na(row,report,{'routing':{proto:[{}]}},'hostname R\n')[1])
                self.assertIn('COMPLETENESS_NOT_DECLARED',check_na(row,dict(report,partial_config=True),{},'')[1])
                self.assertIn('MISSING_ASSUMPTIONS',check_na(dict(row,assumptions=[]),report,{},'')[1])
    def test_baseline_na_flag(self):
        self.assertIn('BASELINE_RULE_NA',check_na({'cis_id':'1.3.1','conditional_status':'NOT_APPLICABLE'},{},{},'')[1])
    def test_external_na_flag(self):
        self.assertIn('NON_ROUTING_NA_WITHOUT_SCOPE_PROOF',check_na({'cis_id':'1.2.6','conditional_status':'NOT_APPLICABLE'},{},{},'')[1])
    def test_interface_protocol_reference(self):
        row={'cis_id':'3.3.2.1','conditional_status':'NOT_APPLICABLE'}
        self.assertIn('PROTOCOL_SEEN_IN_RAW_CFG',check_na(row,{}, {},'interface Gi0/0\n ip ospf 1 area 0\n')[1])
        self.assertIn('PROTOCOL_SEEN_IN_IR',check_na(row,{}, {'interfaces':[{'ospf_bindings':[{}]}]},'')[1])
if __name__=='__main__':unittest.main()
