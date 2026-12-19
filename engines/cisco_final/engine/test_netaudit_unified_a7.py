"""Run in the Cisco root with Flask/TTP installed. No actual network access."""
import io,json,os,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from netaudit_unified_a7 import install,vendor_valid
from webapp_cis90_v2.app import create_app
HUAWEI=Path(os.environ.get('HUAWEI_ROOT',str(Path.home()/'projet-6nlg/HUAWEI_VRP')))
CONFIG=b'sysname HUAWEI-A7-LAB\n#\ntelnet server disable\n#\nreturn\n'
class Integration(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.app=install(create_app({'TESTING':True}),HUAWEI,sys.executable,self.tmp.name);self.c=self.app.test_client();self.c.get('/')
        with self.c.session_transaction() as s:self.headers={'X-CSRF-Token':s['csrf']}
    def norm(self,raw=CONFIG,scope='partial'):
        return self.c.post('/api/multivendor/normalize',headers=self.headers,data={'file':(io.BytesIO(raw),'lab.cfg'),'scope':scope})
    def test_shared_template(self):
        c=self.c.get('/').get_data(as_text=True);h=self.c.get('/?vendor=huawei').get_data(as_text=True)
        for s in (c,h):
            for token in ('vendorSelect','analyzeForm','sidebar','stageParsing','deviceCard','downloadLinks'):self.assertIn(token,s)
        self.assertIn('id="fusionForm"',c);self.assertNotIn('id="fusionForm"',h);self.assertIn('id="huaweiReview"',h);self.assertNotIn('id="huaweiReview"',c)
        self.assertEqual(self.c.get('/api/health').status_code,200)
    def test_wrong_vendor(self):self.assertEqual(self.norm(b'hostname CISCO\nline vty 0 4\nend\n').status_code,422)
    def test_mixed(self):self.assertFalse(vendor_valid(b'sysname HW\nhostname IOS\n'))
    def test_csrf(self):self.assertEqual(self.c.post('/api/multivendor/normalize').status_code,403)
    def test_missing_scope(self):self.assertEqual(self.norm(scope='').status_code,422)
    def test_worker_failure(self):
        with patch('netaudit_unified_a7.run',side_effect=RuntimeError('failed')):self.assertEqual(self.norm().status_code,422)
        self.assertEqual(list(Path(self.tmp.name).iterdir()),[])
    def test_real_huawei_flow(self):
        n=self.norm();self.assertEqual(n.status_code,200,n.get_data(as_text=True));d=n.json;j=d['identifier'];self.assertIsNone(d['audit']);self.assertEqual(d['ir']['device']['vendor'],'huawei');self.assertFalse(d['meta']['completeness_verified']);self.assertFalse((Path(self.tmp.name)/j/'audit').exists())
        a=self.c.post('/api/multivendor/jobs/'+j+'/audit',headers=self.headers);self.assertEqual(a.status_code,200,a.get_data(as_text=True));a=a.json;self.assertEqual(len(a['audit']['results']),61)
        for url in a['downloads'].values():self.assertEqual(self.c.get(url).status_code,200)
        other=self.app.test_client();other.get('/');self.assertEqual(other.get(a['downloads']['ir']).status_code,404)
        req=next(r for r in a['requests']['requests'] if r['rule_id']=='HWT-01');template=self.c.get(a['downloads']['submission']).json
        template.update(reviewer='LAB-SIMULATION',review_reference='A7-SIMULATION',approved=True,changes=[{'rule_id':'HWT-01','path':req['policy_paths'][0],'value':'HUAWEI-A7-LAB'}]);r=self.c.post('/api/multivendor/jobs/'+j+'/review',headers=self.headers,data={'file':(io.BytesIO(json.dumps(template).encode()),'review.json')});self.assertEqual(r.status_code,200,r.get_data(as_text=True));self.assertEqual(next(x for x in r.json['after']['results'] if x['id']=='HWT-01')['status'],'PASS');self.assertEqual(r.json['comparison']['prior_decision_changes'],0)
        self.assertEqual(self.c.get(r.json['downloads']['comparison']).status_code,200)
if __name__=='__main__':unittest.main()
