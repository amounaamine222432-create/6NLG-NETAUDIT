import unittest,tempfile,json,csv,hashlib
from pathlib import Path
from audit_cli import main,cell,render,check
from cisco_defaults.verdicts_final import run
ROOT=Path(__file__).resolve().parent
IR=ROOT/'phase5_validation/corpus/ir/IR04-DIAGNOSTIC.json'
class ReleaseTests(unittest.TestCase):
 def test_outputs_and_parity(self):
  with tempfile.TemporaryDirectory() as td:
   out=Path(td)/'reports';main(['--ir',str(IR),'--mode','both','--declare-complete','--assume-ios15-defaults','--out',str(out)])
   man=json.loads((out/'manifest.json').read_text());self.assertEqual(len(man['files']),6)
   for m in ('partial','complete'):
    report=json.loads((out/(m+'.json')).read_text()); expected=run(json.loads(IR.read_text()),partial_config=m=='partial',declare_complete=m=='complete',assume_ios15_defaults=m=='complete');self.assertEqual(report,expected)
    with (out/(m+'.csv')).open(encoding='utf-8-sig') as f:self.assertEqual(len(list(csv.DictReader(f))),87)
    self.assertIn('Contrôles manuels',(out/(m+'.html')).read_text())
   for name,digest in man['files'].items():self.assertEqual(hashlib.sha256((out/name).read_bytes()).hexdigest(),digest)
   with self.assertRaises(SystemExit):main(['--ir',str(IR),'--out',str(out)])
 def test_reject_partial_assumptions(self):
  with self.assertRaises(SystemExit):main(['--ir',str(IR),'--out','unused','--declare-complete'])
 def test_escape(self):
  self.assertEqual(cell('=1+1'),"'=1+1")
  r=run(json.loads(IR.read_text()));r['controls'][0]['title']='<script>alert(1)</script>';self.assertNotIn('<script>',render(r))
 def test_unlabelled_decision(self):
  r=run(json.loads(IR.read_text()));r['controls'][0]['conditional_status']='FAIL' if r['controls'][0]['status']!='FAIL' else 'PASS'
  with self.assertRaises(ValueError):check(r)
if __name__=='__main__':unittest.main()
