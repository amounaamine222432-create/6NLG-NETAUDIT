"""Real upload -> parser V3 -> IR V5 -> audit V3, without Flask."""
import io,json,hashlib,subprocess,sys,tempfile,unittest,zipfile,collections
from pathlib import Path
from netaudit_proxy.uploads import unpack
from netaudit_proxy.reports import LABELS,file_for
ROOT=Path(__file__).resolve().parents[1]
BENCH=ROOT/'proxy_engine/benchmark_complex_10'

def run_worker(raw,name,vendor,scope='complete',profile='lab',entry=''):
    with tempfile.TemporaryDirectory() as t:
        root=Path(t)/'in';root.mkdir();main,files=unpack(root,raw,name,vendor,entry);out=Path(t)/'result.json'
        p=subprocess.run([sys.executable,'-I',str(ROOT/'netaudit_proxy/worker.py'),'--root',str(root),'--entry',str(main),'--vendor',vendor,'--scope',scope,'--profile',profile,'--out',str(out)],cwd=ROOT,capture_output=True,text=True,timeout=45)
        if p.returncode:raise RuntimeError(p.stdout+' '+p.stderr)
        r=json.loads(out.read_text());r['files']=files;r['meta'].update(filename=name,upload_sha256=hashlib.sha256(raw).hexdigest());return r

def bundle(case):
    b=io.BytesIO();folder=BENCH/case['id']
    with zipfile.ZipFile(b,'w',zipfile.ZIP_DEFLATED) as z:
        for p in folder.rglob('*'):
            if p.is_file():z.write(p,p.relative_to(folder).as_posix())
    return b.getvalue()

class IntegrationOffline(unittest.TestCase):
    def test_10_complex_real_imports(self):
        checks=0;total=0;counts=collections.Counter();directives=0
        for case in json.loads((BENCH/'manifest.json').read_text()):
            with self.subTest(case=case['id']):
                r=run_worker(bundle(case),case['id']+'.zip',case['vendor']);actual={x['id']:x['status'] for x in r['audit']['results']}
                self.assertEqual(len(actual),20 if case['vendor']=='squid' else 46);self.assertTrue(r['stages']['normalization']['preserved']);self.assertEqual(r['stages']['parsing']['unresolved'],0)
                self.assertEqual({k:actual[k] for k in case['expected']},case['expected']);checks+=len(case['expected']);total+=len(actual);counts.update(actual.values());directives+=r['stages']['parsing']['directives']
        self.assertEqual(checks,53);self.assertEqual(total,330);self.assertEqual(directives,365);self.assertEqual(counts['UNKNOWN'],0)
        print('Import complexe:',checks,'/ 53 oracles;',directives,'directives;',total,'verdicts;',dict(counts))
    def test_partial_and_missing_include(self):
        r=run_worker(b'http { include /etc/nginx/missing.conf; server { listen 80; } }','nginx.conf','nginx','complete','actual')
        self.assertEqual(r['stages']['parsing']['unresolved'],1);self.assertFalse(r['meta']['context_usable_for_static_audit']);self.assertGreater(r['audit']['counts']['UNKNOWN'],0)
        r=run_worker(b'http_access deny all\n','squid.conf','squid','partial','actual');self.assertFalse(r['meta']['context_usable_for_static_audit']);self.assertGreater(r['audit']['counts']['UNKNOWN'],0)
    def test_actual_mode_no_lab_assumption(self):
        r=run_worker(b'http_access deny all\n','squid.conf','squid','complete','actual')
        self.assertEqual(next(x for x in r['audit']['results'] if x['id']=='SQ-18')['status'],'UNKNOWN')
    def test_zip_traversal_and_symlink(self):
        for bad in ('../escape.conf','/tmp/escape.conf','a/../../escape.conf'):
            b=io.BytesIO()
            with zipfile.ZipFile(b,'w') as z:z.writestr(bad,'http_access deny all')
            with tempfile.TemporaryDirectory() as t:
                with self.assertRaises(ValueError):unpack(Path(t),b.getvalue(),'x.zip','squid')
        b=io.BytesIO();i=zipfile.ZipInfo('squid.conf');i.create_system=3;i.external_attr=(0o120777<<16)
        with zipfile.ZipFile(b,'w') as z:z.writestr(i,'/etc/passwd')
        with tempfile.TemporaryDirectory() as t:
            with self.assertRaises(ValueError):unpack(Path(t),b.getvalue(),'x.zip','squid')
    def test_exports_and_redaction(self):
        raw=b'http { server { listen 80; location / { proxy_set_header Authorization "Bearer 1234567890abcdefgh"; proxy_pass http://backend; } } }';r=run_worker(raw,'nginx.conf','nginx')
        self.assertNotIn('1234567890abcdefgh',json.dumps(r));
        for k in LABELS:
            data,name,mime=file_for(r,k);self.assertGreater(len(data),0)
            if k=='final_pdf':self.assertTrue(data.startswith(b'%PDF'))
            if k=='bundle_zip':
                with zipfile.ZipFile(io.BytesIO(data)) as z:self.assertIsNone(z.testzip());self.assertIn('audit_json.json',z.namelist())
    def test_cisco_engine(self):
        from webapp_cis90_v2.fusion_workflow import audit
        ir=json.loads((ROOT/'tests/cisco_ir_lab.json').read_text());r=audit(ir,True)
        self.assertEqual(len(r['controls']),87);self.assertEqual(r['conditional_counts'],{'FAIL':19,'NOT_APPLICABLE':15,'PASS':15,'UNKNOWN':38})
    def test_render_templates(self):
        from jinja2 import Environment,FileSystemLoader,select_autoescape
        env=Environment(loader=FileSystemLoader(ROOT/'webapp_cis90_v2/templates'),autoescape=select_autoescape());env.globals['url_for']=lambda endpoint,**kw:'/static/'+kw.get('filename','') if endpoint=='static' else '/code-source'
        for vendor in ('cisco','squid','nginx'):
            html=env.get_template('index.html' if vendor=='cisco' else 'proxy_index.html').render(csrf='test',vendor=vendor)
            self.assertIn('vendorSelect',html);self.assertIn('Cisco IOS 15',html);self.assertIn('Squid',html);self.assertIn('NGINX',html);self.assertIn('value="'+vendor+'" selected',html)
            self.assertIn('analyzeForm' if vendor=='cisco' else 'proxyForm',html)

if __name__=='__main__':unittest.main(verbosity=2)
