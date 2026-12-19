import json, unittest, importlib.util
from pathlib import Path
from copy import deepcopy
from cisco_defaults.integration_contract import prepare_snapshot
from admin_review.core import baseline
from tests_cisco_defaults.test_aaa_candidate import canonical
ROOT=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('display',ROOT/'webapp_cis90_v2/display.py'); display=importlib.util.module_from_spec(spec);spec.loader.exec_module(display)
class FidelityTests(unittest.TestCase):
    def setUp(self):
        self.ir=canonical(); self.ir['system']['identity']['hostname']='R-LAB'; self.ir['system']['management']['lines']=[{'name':'aux 0','allowed_transports':[],'transport_input_removed':False,'exec_enabled':False}]; self.ir=prepare_snapshot(self.ir)
    def rows(self,ir,complete=True):return {r['cis_id']:r for r in baseline(ir,complete,False)['controls']}
    def test_roundtrip(self):
        restored=json.loads(json.dumps(prepare_snapshot(self.ir))); self.assertEqual(self.ir,restored)
        for complete in (False,True): self.assertEqual(self.rows(self.ir,complete),self.rows(restored,complete))
        self.assertEqual(self.rows(restored)['1.2.11']['conditional_status'],'PASS')
    def test_old_projection_loses_evidence(self):
        old=display.readable_json(self.ir);self.assertNotIn('allowed_transports',old['system']['management']['lines'][0]);restored=deepcopy(self.ir); restored['system']['management']['lines']=old['system']['management']['lines'];self.assertEqual(self.rows(restored)['1.2.11']['conditional_status'],'UNKNOWN')
    def test_display_preserves_empty(self):
        self.assertEqual(display.compact_display(self.ir)['system']['management']['lines'][0]['allowed_transports'],[])
    def test_absent_and_removed(self):
        for transports,removed in [(None,False),([],True)]:
            x=deepcopy(self.ir);x['system']['management']['lines'][0].update(allowed_transports=transports,transport_input_removed=removed);self.assertEqual(self.rows(x)['1.2.11']['conditional_status'],'UNKNOWN')
    def snmp(self,comm,complete=True,enabled=None):
        x=deepcopy(self.ir);x['system']['snmp'].update(communities=comm,enabled=enabled);return self.rows(x,complete)
    def check3(self,rows,expected):self.assertEqual([rows[c]['conditional_status'] for c in ('1.5.2','1.5.3','1.5.4')],expected)
    def test_classified_ro(self):
        c=[dict(access='ro',weak_default_name=False,default_name_classification_verified=True)];r=self.snmp(c);self.check3(r,['PASS']*3);self.assertTrue(all(r[cid]['conditional_only'] and r[cid]['status']=='UNKNOWN' for cid in ('1.5.2','1.5.3','1.5.4')));self.check3(self.snmp(c,False),['UNKNOWN']*3)
    def test_public_rw(self):
        c=[dict(access='rw',weak_default_name=True,weak_default_kind='public',default_name_classification_verified=True)];self.check3(self.snmp(c),['PASS','FAIL','FAIL']);self.check3(self.snmp(c,False),['UNKNOWN','FAIL','FAIL'])
    def test_private(self):
        self.check3(self.snmp([dict(access='ro',weak_default_name=True,weak_default_kind='private',default_name_classification_verified=True)]),['FAIL','PASS','PASS'])
    def test_unclassified(self):self.check3(self.snmp([dict(access='unknown')]),['UNKNOWN']*3)
    def test_mixed_inventory(self):self.check3(self.snmp([dict(access='ro',weak_default_name=False,default_name_classification_verified=True),dict(access='unknown')]),['UNKNOWN']*3)
    def test_conflict(self):self.check3(self.snmp([dict(access='ro',weak_default_name=False,default_name_classification_verified=True)],enabled=False),['UNKNOWN']*3)
    def test_empty_inventory(self):self.check3(self.snmp([]),['UNKNOWN']*3)
    def test_inconsistent_classification(self):self.check3(self.snmp([dict(access='ro',weak_default_name=True,default_name_classification_verified=True)]),['UNKNOWN','UNKNOWN','PASS'])
@unittest.skipUnless(importlib.util.find_spec('flask') and importlib.util.find_spec('ttp'),'Flask/TTP indisponibles')
class WebExportTest(unittest.TestCase):
    def test_endpoint_roundtrip(self):
        import io
        from webapp_cis90_v2.app import create_app
        app=create_app({'TESTING':True}); client=app.test_client();client.get('/')
        with client.session_transaction() as session:csrf=session['csrf']
        cfg=b'hostname R-LAB\n!\nline aux 0\n no exec\n transport input none\n!\nend\n'
        response=client.post('/api/stage/audit',headers={'X-CSRF-Token':csrf},data={'file':(io.BytesIO(cfg),'test.cfg'),'complete':'true','defaults':'false'})
        self.assertEqual(response.status_code,200,response.get_data(as_text=True)); result=response.json
        self.assertEqual(result['ir']['system']['management']['lines'][0]['allowed_transports'],[])
        export=client.get(result['downloads']['ir_json']);self.assertEqual(export.status_code,200)
        ir=json.loads(export.data);self.assertEqual(ir,prepare_snapshot(ir));self.assertEqual(ir['system']['management']['lines'][0]['allowed_transports'],[])
        actual={r['cis_id']:r['conditional_status'] for r in baseline(ir,True,False)['controls']}
        self.assertEqual(actual['1.2.11'],'PASS')
        self.assertEqual(baseline(ir,True,False)['conditional_counts'],result['audit']['counts'])
if __name__=='__main__':unittest.main()
