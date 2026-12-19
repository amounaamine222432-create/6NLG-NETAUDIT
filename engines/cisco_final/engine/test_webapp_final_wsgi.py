import io,json,unittest,re
from pathlib import Path
from webapp_cis90_final.app import create_app
ROOT=Path(__file__).resolve().parent
class WebTests(unittest.TestCase):
    def setUp(self):
        self.client=create_app({'TESTING':True}).test_client();page=self.client.get('/');self.assertEqual(page.status_code,200);self.csrf=re.search(rb'data-csrf="([^"]+)"',page.data).group(1).decode()
    def post(self,raw,mode='both',declared=True,defaults=False,csrf=True):
        return self.client.post('/api/audit',data={'file':(io.BytesIO(raw),'test.cfg'),'mode':mode,'declared':str(declared).lower(),'defaults':str(defaults).lower()},headers={'X-CSRF-Token':self.csrf} if csrf else {})
    def test_reference_cases(self):
        folder=ROOT/'configs_test_interface'
        for x in json.loads((folder/'references.json').read_text()):
            with self.subTest(case=x['case']):
                res=self.post((folder/(x['case']+'.cfg')).read_bytes(),defaults=x['mode']=='defaults');self.assertEqual(res.status_code,200,res.get_json());d=res.get_json();r=d['reports']['complete'];self.assertEqual(r['counts'],x['strict_counts']);self.assertEqual(r['conditional_counts'],x['conditional_counts']);self.assertEqual(r['snapshot_sha256'],x['snapshot_sha256']);self.assertEqual(len(r['controls']),87);self.assertEqual(d['reports']['partial']['conditional_changes'],0)
    def test_invalid_options(self):self.assertEqual(self.post(b'version 15.4\n',mode='partial').status_code,400)
    def test_csrf(self):self.assertEqual(self.post(b'version 15.4\n',csrf=False).status_code,403)
if __name__=='__main__':unittest.main()
