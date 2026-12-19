import unittest,tempfile,json
from pathlib import Path
from netaudit import audit_config,detect,ROOT
class TestMV08(unittest.TestCase):
 def test_fixtures(self):
  with tempfile.TemporaryDirectory() as t:
   for p in sorted((ROOT/'multi/samples_mv06c').glob('*.txt')):
    with self.subTest(p=p.name):
     out=Path(t)/p.stem;r=audit_config(p,out,lab_fixture=p.stem)
     expected=json.loads((ROOT/'multi/results_mv06d'/p.stem/'actual_static.json').read_text())
     self.assertEqual([x['native'] for x in r['controls']],expected)
     self.assertTrue((out/'audit.html').exists())
 def test_strict(self):
  with tempfile.TemporaryDirectory() as t:
   for p in sorted((ROOT/'multi/samples_mv06c').glob('*.txt')):
    r=audit_config(p,Path(t)/p.stem);self.assertEqual(r['mode'],'STRICT');self.assertFalse(any('LAB_' in str(x['native'].get('qualification','')) for x in r['controls']))
 def test_detection(self):
  self.assertEqual(detect('hostname R1\ninterface Gi0/0'),'cisco')
  for text in ('garbage','hostname R1\nset system host-name R2'):
   with self.assertRaises(ValueError):detect(text)
 def test_wrong_vendor(self):
  with tempfile.TemporaryDirectory() as t:
   with self.assertRaises(ValueError):audit_config(ROOT/'multi/samples_mv06c/fortigate-compliant.txt',Path(t)/'out',vendor='juniper')
 def test_wrong_fixture(self):
  with tempfile.TemporaryDirectory() as t:
   with self.assertRaises(ValueError):audit_config(ROOT/'multi/samples_mv06c/fortigate-compliant.txt',Path(t)/'out',lab_fixture='fortigate-noncompliant')
if __name__=='__main__':unittest.main()
