import unittest,json,copy
from pathlib import Path
import importlib.util
spec=importlib.util.spec_from_file_location("review_workflow_under_test",Path(__file__).resolve().parent/"webapp_cis90_v2/review_workflow.py")
w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
consolidate,requirements=w.consolidate,w.requirements
from admin_review.dynamic import document
from admin_review.core import baseline
from review_remaining import synthetic
from tests_cisco_defaults.test_aaa_candidate import canonical
class ReviewInterfaceTests(unittest.TestCase):
    def setUp(self):
        ir=json.loads(Path('review10_lab_ir.json').read_text()); initial=canonical(); initial['system']['identity']['hostname']='R-FUSION-LAB'; initial['system']['management']['ssh'].update(version=2,version_setting='configured')
        def package(ir,h,complete):
            r=baseline(ir,complete,False);return dict(ir=ir,sha256=h,native=r,audit=dict(counts=r['conditional_counts'],automated=[dict(x,status=x['conditional_status'],remediation='Test') for x in r['controls']]))
        self.initial=package(initial,'a'*64,False);self.merged=package(ir,'b'*64,True)
    def test_simulation(self):
        old=copy.deepcopy(self.merged);r=consolidate(self.initial,self.merged,simulation=True);self.assertEqual(r['after_counts'],dict(PASS=53,FAIL=12,UNKNOWN=0,NOT_APPLICABLE=22));self.assertEqual(r['resolved'],10);self.assertEqual(len(r['controls']),87);self.assertEqual(old,self.merged);self.assertTrue(r['simulation']);self.assertFalse(r['attestation_authenticated']);self.assertEqual(r['initial_counts']['PASS'],2)
    def test_empty(self):
        r=consolidate(self.initial,self.merged,document(requirements(self.merged)));self.assertEqual(r['before_counts'],r['after_counts']);self.assertFalse(r['simulation'])
    def test_wrong_binding(self):
        d=document(requirements(self.merged));d['binding']['config_sha256']='c'*64
        with self.assertRaises(ValueError):consolidate(self.initial,self.merged,d)
    def test_synthetic_document_rejected(self):
        with self.assertRaises(ValueError):consolidate(self.initial,self.merged,synthetic(requirements(self.merged)))
    def test_exclusive_modes(self):
        with self.assertRaises(ValueError):consolidate(self.initial,self.merged,{},True)
    def test_rows_and_matrix(self):
        r=consolidate(self.initial,self.merged,simulation=True);self.assertEqual(sum(r['transitions'].values()),87);self.assertEqual(r['transitions']['UNKNOWN -> PASS'],4);self.assertEqual(r['transitions']['UNKNOWN -> FAIL'],1);self.assertEqual(r['transitions']['UNKNOWN -> NOT_APPLICABLE'],5);self.assertTrue(all(x['before']==x['after'] for x in r['controls'] if x['before']!='UNKNOWN'))

@unittest.skipUnless(importlib.util.find_spec('flask') and importlib.util.find_spec('ttp'),'Flask/TTP indisponibles ; exécuter sous WSL')
class ReviewHTTPTests(unittest.TestCase):
    def setUp(self):
        import io
        from webapp_cis90_v2.app import create_app
        self.app=create_app({'TESTING':True});self.client=self.app.test_client();self.client.get('/')
        with self.client.session_transaction() as s:self.headers={'X-CSRF-Token':s['csrf']}
        p=Path(__file__).resolve().parent/'examples_review_interface';initial=(p/'test_unique_initial.cfg').read_bytes();sup=(p/'test_unique_supplement_mixte.cfg').read_bytes()
        r=self.client.post('/api/stage/audit',headers=self.headers,data={'file':(io.BytesIO(initial),'initial.cfg'),'complete':'false'});self.assertEqual(r.status_code,200);a=r.json
        r=self.client.post('/api/fusion/'+a['identifier'],headers=self.headers,data={'initial':(io.BytesIO(initial),'initial.cfg'),'file':(io.BytesIO(sup),'sup.cfg'),'same_snapshot':'true','merged_complete':'true'});self.assertEqual(r.status_code,200);self.fusion=r.json;self.url='/api/review/'+r.json['fusion_id']
    def test_web_simulation_exports(self):
        self.assertEqual(self.fusion['merged']['audit']['counts'],dict(PASS=49,FAIL=11,UNKNOWN=10,NOT_APPLICABLE=17))
        p=self.client.get(self.url);self.assertEqual(p.status_code,200);self.assertEqual(p.json['requirements']['unknown'],10)
        r=self.client.post(self.url,headers=self.headers,data={'mode':'simulation'});self.assertEqual(r.status_code,200,r.get_data(as_text=True));self.assertEqual(r.json['review']['after_counts'],dict(PASS=53,FAIL=12,UNKNOWN=0,NOT_APPLICABLE=22));self.assertTrue(r.json['review']['simulation'])
        for k,u in r.json['downloads'].items():
            x=self.client.get(u);self.assertEqual(x.status_code,200);self.assertTrue(x.data)
        self.assertEqual(self.client.get(self.fusion['merged']['downloads']['audit_json']).json['counts']['UNKNOWN'],10)
    def test_web_security(self):
        import io
        self.assertEqual(self.client.post(self.url,data={'mode':'simulation'}).status_code,403)
        other=self.app.test_client();other.get('/');self.assertEqual(other.get(self.url).status_code,404)
        d=self.client.get(self.url).json['template'];d['binding']['config_sha256']='c'*64
        self.assertEqual(self.client.post(self.url,headers=self.headers,data={'mode':'document','verified':'true','document':(io.BytesIO(json.dumps(d).encode()),'d.json')}).status_code,422)

if __name__=='__main__':unittest.main()
