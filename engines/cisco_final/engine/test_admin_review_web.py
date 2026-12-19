import io,re,json,unittest
from pathlib import Path
try:
 import flask,ttp,ttp_templates
except ImportError:
 AVAILABLE=False
else:
 AVAILABLE=True
@unittest.skipUnless(AVAILABLE,'Flask/TTP requis sous WSL')
class AdminWebTests(unittest.TestCase):
 def setUp(self):
  from webapp_cis90_final.app import create_app
  self.client=create_app({'TESTING':True}).test_client();page=self.client.get('/');self.csrf=re.search(rb'data-csrf="([^"]+)"',page.data).group(1).decode();self.raw=Path('R-6NLG-DEFAULTS.cfg').read_bytes();r=self.client.post('/api/audit',data={'file':(io.BytesIO(self.raw),'test.cfg'),'mode':'complete','declared':'true','defaults':'true'},headers={'X-CSRF-Token':self.csrf});self.assertEqual(r.status_code,200);self.report=r.get_json()['reports']['complete']
 def post(self,answers=None,csrf=True,snapshot=None):
  d={'file':(io.BytesIO(self.raw),'test.cfg'),'declared':'true','defaults':'true','snapshot_sha256':snapshot or self.report['snapshot_sha256']}
  if answers is not None:d['answers']=json.dumps(answers)
  return self.client.post('/api/admin-review',data=d,headers={'X-CSRF-Token':self.csrf} if csrf else {})
 def test_questionnaire_and_review(self):
  r=self.post();self.assertEqual(r.status_code,200);a=r.get_json()['template'];a.update(reviewer='LAB',evidence_reference='synthetic',scope={'aux':False,'tty':False},approved_exceptions=['1.2.3','1.2.6','1.2.11','1.1.5','1.2.8']);r=self.post(a);self.assertEqual(r.status_code,200);self.assertEqual(r.get_json()['resolved'],5)
 def test_csrf_and_binding(self):
  self.assertEqual(self.post(csrf=False).status_code,403);self.assertEqual(self.post(snapshot='bad').status_code,400)
