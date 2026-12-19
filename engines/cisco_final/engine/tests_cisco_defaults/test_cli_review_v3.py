import unittest, json, tempfile
from pathlib import Path
from copy import deepcopy
from tests_cisco_defaults.test_aaa_candidate import canonical
from cisco_defaults.cli_review_v3 import review_v3, main, digest
from cisco_defaults.integration_contract import prepare_snapshot

class V3Tests(unittest.TestCase):
    def setUp(self):
        self.ir=canonical(); self.s=self.ir['system']; self.a=self.s['aaa']; self.a['enabled']=True
    def row(self,cid,**kw): return next(r for r in review_v3(self.ir,**kw)['controls'] if r['cis_id']==cid)['candidate_verdict']
    def att(self,ids=(),scope=None,exceptions=()): return dict(snapshot_sha256=digest(prepare_snapshot(self.ir)),reviewer='synthetic test',evidence_reference='synthetic fixture',verified_inventory=list(ids),verified_scope=scope or {},approved_exceptions=list(exceptions))
    def login(self): self.a['authentication_method_lists']=[dict(name='default',service='login',local_setting='configured',methods=[dict(method='local')])]
    def test_login(self): self.login(); self.assertEqual(self.row('1.1.2'),'PASS')
    def test_duplicate(self): self.login(); self.a['authentication_method_lists']*=2; self.assertEqual(self.row('1.1.2'),'UNKNOWN')
    def test_none(self): self.login(); self.a['authentication_method_lists'][0]['methods']=[dict(method='none')]; self.assertEqual(self.row('1.1.2'),'UNKNOWN')
    def test_console(self): self.login(); self.s['management']['lines']=[dict(name='con 0',authentication=dict(method='aaa',method_list='default'))]; self.assertEqual(self.row('1.1.4'),'PASS')
    def test_vty(self): self.login(); self.s['management']['lines']=[dict(name='vty 0 4',authentication=dict(method='aaa',method_list='default'))]; self.assertEqual(self.row('1.1.6'),'UNKNOWN'); self.assertEqual(self.row('1.1.6',partial_config=False,attestation=self.att(['1.1.6'])),'PASS')
    def test_aaa_absence(self): self.assertEqual(self.row('1.1.7',partial_config=False),'UNKNOWN'); self.assertEqual(self.row('1.1.7',partial_config=False,attestation=self.att(['1.1.7'])),'FAIL')
    def test_partial_absence(self): self.assertEqual(self.row('1.1.7',attestation=self.att(['1.1.7'])),'UNKNOWN')
    def test_banner_absence(self): self.assertEqual(self.row('1.3.2',partial_config=False,attestation=self.att(['1.3.2'])),'FAIL')
    def test_na(self): self.assertEqual(self.row('3.3.4.1',attestation=self.att(scope={'bgp':False},exceptions=['3.3.4.1'])),'NOT_APPLICABLE')
    def test_na_without_approval(self): self.assertEqual(self.row('3.3.4.1',attestation=self.att(scope={'bgp':False})),'UNKNOWN')
    def test_default(self): self.assertEqual(self.row('2.1.5',partial_config=False,attestation=self.att(['2.1.5'])),'UNKNOWN')
    def test_snapshot(self): a=self.att(); a['snapshot_sha256']='bad'; self.assertRaises(ValueError,review_v3,self.ir,attestation=a)
    def test_ntp(self): self.s['ntp']['servers']=[dict(address='192.0.2.1')]; self.assertEqual(self.row('2.3.1.4',partial_config=False,attestation=self.att(['2.3.1.4'])),'FAIL')
    def test_immutable(self): before=deepcopy(self.ir); r=review_v3(self.ir); self.assertEqual(before,self.ir); self.assertEqual(len(r['controls']),87); self.assertFalse(r['automatic_application']); self.assertTrue(all(x['retained_verdict']==x['baseline_verdict'] for x in r['controls']))
    def test_cli(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t); src=p/'ir.json'; src.write_text(json.dumps(self.ir)); main(['--ir',str(src),'--out',str(p/'out'),'--mode','partial']); self.assertEqual(len(json.loads((p/'out'/'partial.json').read_text())['controls']),87)
