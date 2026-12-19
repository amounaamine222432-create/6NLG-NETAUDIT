"""Regression tests for the updated existing NetAudit interface."""
import importlib.util
import io
import json
from pathlib import Path
import unittest
from zipfile import ZipFile

ROOT=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('fusion_workflow_under_test',ROOT/'webapp_cis90_v2/fusion_workflow.py')
w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
INITIAL='hostname R-FUSION-LAB\n!\nip ssh version 2\n!\nline vty 0 4\n transport input ssh\n!\nend\n'
SUPPLEMENT='hostname R-FUSION-LAB\n!\nip ssh time-out 60\nip ssh authentication-retries 3\nno cdp run\nlogging on\n!\nline vty 0 4\n exec-timeout 5 0\n!\nend\n'

class WorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ir=json.loads((ROOT/'phase5_validation/corpus/ir/IR04-DIAGNOSTIC.json').read_text())
    def test_no_defaults(self):
        for complete in (False,True):
            r=w.audit(self.ir,complete)
            self.assertFalse(r['ios15_defaults_assumed']);self.assertEqual(r['completeness_declared'],complete)
            self.assertEqual(len(r['controls']),87)
            self.assertEqual(sum(r['conditional_counts'].values()),87)
    def test_partial_no_na(self):
        r=w.audit(self.ir,False);self.assertEqual(r['conditional_counts']['NOT_APPLICABLE'],0)
    def test_requests_exact(self):
        for complete in (False,True):
            r=w.audit(self.ir,complete);q=w.requests_for(r)
            self.assertEqual({x['cis_id'] for x in q['controls']},{x['cis_id'] for x in r['controls'] if x['conditional_status']=='UNKNOWN'})
            self.assertEqual(q['unknown'],r['conditional_counts']['UNKNOWN'])
    def test_comparison(self):
        a=w.audit(self.ir,False);b=w.audit(self.ir,True);c=w.compare(a,b)
        self.assertEqual(len(c['controls']),87);self.assertEqual(sum(c['transitions'].values()),87)
        self.assertFalse(c['before_complete']);self.assertTrue(c['after_complete']);self.assertFalse(c['defaults'])
    def test_merge(self):
        cfg,r=w.safe_merge(INITIAL,SUPPLEMENT);self.assertEqual(r['status'],'MERGED');self.assertIn(' exec-timeout 5 0',cfg);self.assertIn('ip ssh version 2',cfg);self.assertEqual(r['conflicts'],[])
    def test_conflict(self):
        cfg,r=w.safe_merge(INITIAL,'hostname R-FUSION-LAB\nip ssh version 1\nend\n');self.assertIsNone(cfg);self.assertEqual(r['status'],'BLOCKED');self.assertTrue(r['conflicts'])
    def test_event_redaction(self):
        cfg,r=w.safe_merge('hostname R1\nend\n','hostname R1\nsnmp-server community CONFIDENTIEL ro\nend\n');self.assertNotIn('CONFIDENTIEL',json.dumps(r));self.assertNotIn('sha256',json.dumps(r))
    def test_escaped_html(self):
        self.assertNotIn('<script>alert',w.html_report('Test',{'x':'<script>alert(1)</script>'}))
    def test_csv_formula_escape(self):
        self.assertIn("'=1+1",w.csv_report([{'x':'=1+1'}],['x']))
    def test_ui_no_old_import(self):
        s=(ROOT/'webapp_cis90_v2/templates/index.html').read_text();self.assertNotIn('id="defaults"',s);self.assertNotIn('id="reviewDocument"',s);self.assertIn('id="supplementFile"',s)

HAS_WEB=importlib.util.find_spec('flask') is not None and importlib.util.find_spec('ttp') is not None
@unittest.skipUnless(HAS_WEB,'Flask/TTP indisponibles ; exécuter sous WSL')
class WebTests(unittest.TestCase):
    def setUp(self):
        from webapp_cis90_v2.app import create_app
        self.app=create_app({'TESTING':True});self.c=self.app.test_client();self.c.get('/')
        with self.c.session_transaction() as s:self.csrf=s['csrf']
        self.headers={'X-CSRF-Token':self.csrf}
    def audit(self,complete='false',defaults='false'):
        return self.c.post('/api/stage/audit',headers=self.headers,data={'file':(io.BytesIO(INITIAL.encode()),'initial.cfg'),'complete':complete,'defaults':defaults})
    def fusion(self,identifier,supp=SUPPLEMENT,initial=INITIAL,same='true',complete='false'):
        return self.c.post('/api/fusion/'+identifier,headers=self.headers,data={'initial':(io.BytesIO(initial.encode()),'initial.cfg'),'file':(io.BytesIO(supp.encode()),'supplement.cfg'),'same_snapshot':same,'merged_complete':complete,'defaults':'false'})
    def test_complete_flow_zip(self):
        a=self.audit();self.assertEqual(a.status_code,200,a.get_data(as_text=True));a=a.json;self.assertFalse(a['audit_options']['defaults']);self.assertEqual(a['requirements']['unknown'],a['audit']['counts']['UNKNOWN'])
        r=self.fusion(a['identifier']);self.assertEqual(r.status_code,200,r.get_data(as_text=True));r=r.json;self.assertEqual(r['merge']['status'],'MERGED');self.assertIn('parsing',r['supplementary']);self.assertIn('ir',r['supplementary']);self.assertNotIn('audit',r['supplementary']);self.assertEqual(len(r['comparison']['controls']),87);self.assertFalse(r['merged']['audit_options']['defaults']);self.assertGreater(r['comparison']['resolved'],0)
        for d in [a['downloads'],r['supplementary']['downloads'],r['merged']['downloads'],r['downloads']]:
            for url in d.values(): self.assertEqual(self.c.get(url).status_code,200,url)
        z=self.c.get(r['downloads']['bundle_zip']);self.assertEqual(z.status_code,200)
        with ZipFile(io.BytesIO(z.data)) as archive:self.assertIsNone(archive.testzip());self.assertIn('merged/audit_html.html',archive.namelist());self.assertIn('comparison.csv',archive.namelist())
    def test_conflicts(self):
        a=self.audit().json;r=self.fusion(a['identifier'],supp='hostname R-FUSION-LAB\nip ssh version 1\nend\n');self.assertEqual(r.status_code,200);self.assertEqual(r.json['merge']['status'],'BLOCKED');self.assertNotIn('merged',r.json);self.assertNotIn('comparison',r.json)
    def test_binding(self):
        a=self.audit().json;self.assertEqual(self.fusion(a['identifier'],initial=INITIAL+'\n').status_code,422);self.assertEqual(self.fusion(a['identifier'],same='false').status_code,422)
    def test_defaults_disabled(self):self.assertEqual(self.audit('true','true').status_code,422)
    def test_session_isolation(self):
        a=self.audit().json;other=self.app.test_client();other.get('/');self.assertEqual(other.get(a['downloads']['audit_json']).status_code,404)
    def test_old_import_disabled(self): self.assertEqual(self.c.post('/api/review/old').status_code,404)
    def test_final_scope_independent(self):
        a=self.audit().json;r=self.fusion(a['identifier'],complete='true');self.assertEqual(r.status_code,200);self.assertFalse(r.json['comparison']['before_complete']);self.assertTrue(r.json['comparison']['after_complete'])
    def test_csrf(self): self.assertEqual(self.c.post('/api/stage/audit').status_code,403)

if __name__=='__main__': unittest.main()
