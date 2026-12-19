import unittest, tempfile, json, csv
from pathlib import Path
from copy import deepcopy
from tests_cisco_defaults.test_aaa_candidate import canonical
from cisco_defaults.cli_review import review, main
class ReviewTests(unittest.TestCase):
    def setUp(self): self.ir=canonical(); self.s=self.ir['system']
    def row(self,cid,**kw): return next(r for r in review(self.ir,**kw)['controls'] if r['cis_id']==cid)
    def test_hostname(self): self.s['identity']['hostname']='R1'; self.assertEqual(self.row('2.1.1.1.1')['candidate_verdict'],'PASS')
    def test_domain(self): self.s['identity']['domain_name']='lab.example'; self.assertEqual(self.row('2.1.1.1.2')['candidate_verdict'],'PASS')
    def test_buffer(self): self.s['logging'].update(buffered_enabled=True,buffer_size_bytes=16384); self.assertEqual(self.row('2.2.2')['candidate_verdict'],'PASS')
    def test_buffer_disabled(self): self.s['logging']['buffered_enabled']=False; self.assertEqual(self.row('2.2.2')['candidate_verdict'],'FAIL')
    def test_log_host(self): self.s['logging']['destinations']=[{'address':'192.0.2.1'}]; self.assertEqual(self.row('2.2.4')['candidate_verdict'],'PASS')
    def test_timestamps(self): self.s['logging']['timestamps']=[{'category':'debug','format':'datetime'}]; self.assertEqual(self.row('2.2.6')['candidate_verdict'],'PASS')
    def test_ntp(self): self.s['ntp']['servers']=[{'address':'192.0.2.1'}]; self.assertEqual(self.row('2.3.2')['candidate_verdict'],'PASS')
    def test_banner(self): self.s['identity']['banners']=[{'type':'login','text_present':True}]; self.assertEqual(self.row('1.3.2')['candidate_verdict'],'PASS')
    def test_banner_empty(self): self.s['identity']['banners']=[{'type':'login','text_present':False}]; self.assertEqual(self.row('1.3.2')['candidate_verdict'],'FAIL')
    def test_source_route(self): self.s['ip_services']['source_routing']=True; self.assertEqual(self.row('3.1.1')['candidate_verdict'],'FAIL')
    def test_missing(self): self.assertEqual(self.row('2.1.1.1.1',partial_config=False)['candidate_verdict'],'UNKNOWN')
    def test_default_blocked(self): self.assertEqual(self.row('2.1.5',partial_config=False)['candidate_verdict'],'UNKNOWN')
    def test_na_blocked(self): self.assertEqual(self.row('3.3.4.1',partial_config=False)['candidate_verdict'],'UNKNOWN')
    def test_coverage(self): r=review(self.ir); self.assertEqual(len({x['cis_id'] for x in r['controls']}),87); self.assertFalse(r['automatic_application']); self.assertTrue(all(x['retained_verdict']==x['baseline_verdict'] for x in r['controls']))
    def test_immutable(self): before=deepcopy(self.ir); review(self.ir); self.assertEqual(before,self.ir)
    def test_cli(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t); src=p/'ir.json'; src.write_text(json.dumps(self.ir)); main(['--ir',str(src),'--out',str(p/'out')]);
            for mode in ('partial','complete'):
                self.assertEqual(len(json.loads((p/'out'/f'{mode}.json').read_text())['controls']),87)
                with (p/'out'/f'{mode}.csv').open() as f: self.assertEqual(len(list(csv.DictReader(f))),87)
