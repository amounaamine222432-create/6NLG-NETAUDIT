import json, unittest
from pathlib import Path
from unittest.mock import patch
from io import BytesIO
try:
    import flask
except ImportError:
    flask=None
from admin_review.core import baseline, questionnaire, template, review
IR=json.loads(Path('phase5_validation/corpus/ir/IR04-DIAGNOSTIC.json').read_text())
class DocumentCore(unittest.TestCase):
    def test_imported_facts(self):
        a=template(questionnaire(IR,True,True));a.update(reviewer='LAB',evidence_reference='synthetic',scope={'aux':False,'tty':False},approved_exceptions=['1.2.3','1.2.6','1.2.11','1.1.5','1.2.8'])
        r=review(IR,json.loads(json.dumps(a)),True,True);self.assertEqual(r['resolved'],5);self.assertEqual(r['after_counts']['UNKNOWN'],25)
    def test_wrong_snapshot(self):
        a=template(questionnaire(IR,True,True));a['snapshot_sha256']='wrong'
        with self.assertRaises(ValueError): review(IR,a,True,True)
@unittest.skipUnless(flask,'Flask required')
class LegacyWeb(unittest.TestCase):
    def test_document_flow(self):
        from webapp_cis90_v2.app import create_app
        c=create_app({'TESTING':True}).test_client();self.assertEqual(c.get('/').status_code,200)
        with c.session_transaction() as s: csrf=s['csrf']
        headers={'X-CSRF-Token':csrf}
        with patch('webapp_cis90_v2.app.pipeline',return_value=({'records':[],'unmatched_lines':[],'record_count':0,'unmatched_count':0},IR)):
            r=c.post('/api/stage/audit',data={'file':(BytesIO(b'hostname LAB'),'r.cfg'),'complete':'true','defaults':'true'},headers=headers)
        self.assertEqual(r.status_code,200,r.get_data(as_text=True));j=r.get_json();self.assertEqual(j['conditional_counts'],baseline(IR,True,True)['conditional_counts'])
        a=json.loads(c.get(j['downloads']['document_json']).data);a.update(reviewer='LAB',evidence_reference='synthetic',scope={'aux':False},approved_exceptions=['1.2.3','1.2.6','1.2.11'])
        url='/api/review/'+j['review_id'];r=c.post(url,data={'document':(BytesIO(json.dumps(a).encode()),'facts.json')},headers=headers);self.assertEqual(r.status_code,200,r.get_data(as_text=True));self.assertEqual(r.get_json()['resolved'],3)
        a['snapshot_sha256']='wrong';r=c.post(url,data={'document':(BytesIO(json.dumps(a).encode()),'facts.json')},headers=headers);self.assertEqual(r.status_code,422)
        self.assertEqual(c.post(url,data={}).status_code,403)
