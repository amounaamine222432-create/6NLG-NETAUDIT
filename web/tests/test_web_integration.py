"""HTTP integration tests to execute in the user's existing Flask/TTP environment."""
import io,json,re,unittest,zipfile,importlib.util
from pathlib import Path
from tests.test_integration_offline import BENCH,bundle
ROOT=Path(__file__).resolve().parents[1]
@unittest.skipUnless(all(importlib.util.find_spec(m) for m in ('flask','ttp','ttp_templates')),'Flask / TTP / TTP templates indisponibles.')
class WebIntegration(unittest.TestCase):
    def setUp(self):
        from webapp_cis90_v2.app import create_app
        self.app=create_app({'TESTING':True});self.client=self.app.test_client();page=self.client.get('/');self.assertEqual(page.status_code,200);self.csrf=re.search(rb'data-csrf="([^"]+)"',page.data).group(1).decode();self.headers={'X-CSRF-Token':self.csrf}
    def test_pages(self):
        for v in ('cisco','squid','nginx'):
            r=self.client.get('/?vendor='+v);self.assertEqual(r.status_code,200);self.assertIn(b'vendorSelect',r.data)
        self.assertEqual(self.client.get('/?vendor=unsupported').status_code,404);self.assertEqual(self.client.get('/api/health').status_code,200)
    def test_cisco_original_pipeline(self):
        text=b'version 15.4\nhostname R-TEST-LAB\nno cdp run\nip ssh version 2\nline vty 0 4\n transport input ssh\n exec-timeout 5 0\nend\n'
        r=self.client.post('/api/stage/audit',data={'file':(io.BytesIO(text),'router.cfg'),'complete':'true','defaults':'false'},headers=self.headers)
        self.assertEqual(r.status_code,200,r.get_json());self.assertEqual(len(r.get_json()['audit']['automated']),87)
        for link in r.get_json()['downloads'].values():self.assertEqual(self.client.get(link).status_code,200)
    def test_proxy_chain_and_exports(self):
        for case in json.loads((BENCH/'manifest.json').read_text()):
            with self.subTest(case=case['id']):
                r=self.client.post('/api/proxy/analyze',data={'file':(io.BytesIO(bundle(case)),case['id']+'.zip'),'scope':'complete','profile':'lab','vendor':case['vendor']},headers=self.headers)
                self.assertEqual(r.status_code,200,r.get_json());j=r.get_json();actual={x['id']:x['status'] for x in j['audit']['results']};self.assertEqual({k:actual[k] for k in case['expected']},case['expected']);self.assertTrue(j['stages']['normalization']['preserved'])
                if case['id'] in ('SQ-C01','NG-C01'):
                    for d in j['downloads'].values():self.assertEqual(self.client.get(d['url']).status_code,200,d)
                    link=j['downloads']['audit_json']['url'];other=self.app.test_client();other.get('/');self.assertEqual(other.get(link).status_code,404)
                    self.assertEqual(self.client.post('/api/proxy/clear',headers=self.headers).status_code,200);self.assertEqual(self.client.get(link).status_code,404)
    def test_reject_no_csrf(self):self.assertEqual(self.client.post('/api/proxy/analyze').status_code,403)
if __name__=='__main__':unittest.main(verbosity=2)
