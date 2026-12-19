import unittest,json
from pathlib import Path
from copy import deepcopy
from cisco_defaults.verdicts_final import run
from cisco_defaults.ospf_complete import evaluate
from tests_cisco_defaults.test_aaa_candidate import canonical

class CorrectionTests(unittest.TestCase):
    def setUp(self):
        self.ir=json.loads((Path(__file__).resolve().parents[1]/'phase5_validation/corpus/ir/IR04-DIAGNOSTIC.json').read_text())
    def rows(self,ir=None,complete=True):
        return {x['cis_id']:x for x in run(ir or self.ir,partial_config=not complete,declare_complete=complete)['controls']}
    def test_ospf_missing(self):
        before=deepcopy(self.ir); r=self.rows()
        for cid in ('3.3.2.1','3.3.2.2'):
            self.assertEqual(r[cid]['status'],'UNKNOWN');self.assertEqual(r[cid]['conditional_status'],'FAIL');self.assertTrue(r[cid]['conditional_only']);self.assertTrue(r[cid]['assumptions'])
        self.assertEqual(before,self.ir)
    def test_partial(self):
        for cid in ('3.3.2.1','3.3.2.2'):self.assertEqual(self.rows(complete=False)[cid]['conditional_status'],'UNKNOWN')
    def test_ospf_positive(self):
        self.ir['routing']['ospf'][0]['areas']=[dict(area_id='0',authentication=dict(method='message_digest'))]
        self.ir['routing']['interface_authentication']=[dict(interface='GigabitEthernet0/1',protocol='ospf',authentication=dict(keys=[dict(kind='message_digest',key_id=1,algorithm='md5',secret_configured=True)]))]
        r=self.rows();self.assertEqual(r['3.3.2.1']['conditional_status'],'PASS');self.assertEqual(r['3.3.2.2']['conditional_status'],'PASS')
    def test_ospf_partial_keys(self):
        self.ir['routing']['ospf'][0]['passive_interfaces']=[]
        self.ir['routing']['interface_authentication']=[dict(interface='GigabitEthernet0/1',protocol='ospf',authentication=dict(keys=[dict(kind='message_digest',key_id=1,algorithm='md5',secret_configured=True)]))]
        self.assertEqual(self.rows()['3.3.2.2']['conditional_status'],'FAIL')
    def test_ospf_v3_abstains(self):
        self.ir['routing']['ospf'][0]['version']=3;self.assertIsNone(evaluate(self.ir,'3.3.2.1'))
    def test_identity_missing(self):
        r=self.rows(canonical());self.assertEqual(r['2.1.1.1.1']['conditional_status'],'FAIL');self.assertEqual(r['2.1.1.1.2']['conditional_status'],'FAIL')
    def test_aux(self):
        ir=canonical();ir['system']['management']['lines']=[dict(name='aux 0',exec_enabled=False,allowed_transports=['none'])];r=self.rows(ir)
        for cid in ('1.2.3','1.2.11'):self.assertEqual(r[cid]['conditional_status'],'PASS')
    def test_snmp_group(self):
        ir=canonical();ir['system']['snmp']['groups']=[dict(name='lab',security_level='priv')];self.assertEqual(self.rows(ir)['1.5.9']['conditional_status'],'PASS')
    def test_snmp_acl_missing(self):
        ir=canonical();ir['system']['snmp']['communities']=[dict(access='ro')];self.assertEqual(self.rows(ir)['1.5.5']['conditional_status'],'FAIL');self.assertEqual(self.rows(ir,complete=False)['1.5.5']['conditional_status'],'UNKNOWN')
    def test_bgp_direct(self):
        ir=canonical();ir['routing']['bgp']=[dict(local_as=65001,neighbors=[dict(peer='192.0.2.2',remote_as=65002,authentication=dict(method='tcp_md5',secret_configured=True))])];self.assertEqual(self.rows(ir)['3.3.4.1']['conditional_status'],'PASS');self.assertEqual(self.rows(ir,complete=False)['3.3.4.1']['conditional_status'],'UNKNOWN')
if __name__=='__main__':unittest.main()
