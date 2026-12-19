import unittest,json
from copy import deepcopy
from admin_review.core import baseline
from tests_cisco_defaults.test_aaa_candidate import canonical

class SNMPACLTests(unittest.TestCase):
    def setUp(self):
        self.ir=canonical()
        self.ir['system']['snmp']['communities']=[{'access':'ro','access_list':'MGMT'}]
        self.acl={'name':'MGMT','family':'ipv4','entries':[{'action':'permit','source':{'kind':'wildcard','address':'192.0.2.0','wildcard_mask':'0.0.0.255'}},{'action':'deny','source':{'kind':'any'}}]}
        self.ir['security']['acls']=[self.acl]
    def rows(self,complete=True):
        return {r['cis_id']:r for r in baseline(self.ir,complete,False)['controls']}
    def check_acl(self,want,complete=True):
        rows=self.rows(complete); self.assertEqual(rows['1.5.5']['conditional_status'],want);self.assertEqual(rows['1.5.6']['conditional_status'],'UNKNOWN');self.assertEqual(rows['1.2.4']['conditional_status'],'UNKNOWN');return rows
    def test_valid(self):
        r=self.check_acl('PASS');self.assertEqual(r['1.5.5']['status'],'UNKNOWN');self.assertTrue(r['1.5.5']['conditional_only'])
    def test_partial(self):self.check_acl('UNKNOWN',False)
    def test_missing_reference(self):
        self.ir['system']['snmp']['communities'][0].pop('access_list');self.check_acl('FAIL');self.check_acl('UNKNOWN',False)
    def test_missing_definition(self):
        self.ir['security']['acls']=[];self.check_acl('FAIL');self.check_acl('UNKNOWN',False)
    def test_duplicate_definition(self):
        from cisco_defaults.integration_contract import InterfaceContractError
        self.ir["security"]["acls"].append(deepcopy(self.acl))
        with self.assertRaises(InterfaceContractError): self.rows()
    def test_empty_acl(self):
        self.acl['entries']=[];self.check_acl('UNKNOWN')
    def test_multiple_communities(self):
        self.ir['system']['snmp']['communities'].append({'access':'ro','access_list':'OTHER'});self.check_acl('FAIL')
    def test_disabled_conflict(self):
        self.ir['system']['snmp']['enabled']=False;self.check_acl('UNKNOWN')
    def test_no_communities(self):
        self.ir['system']['snmp']['communities']=[];self.check_acl('UNKNOWN')
    def test_policy_not_inferred(self):
        self.acl['entries']=[{'action':'permit','source':{'kind':'any'}}];self.check_acl('PASS')
    def test_no_mutation(self):
        old=deepcopy(self.ir);self.check_acl('PASS');self.assertEqual(old,self.ir)
if __name__=='__main__':unittest.main()
