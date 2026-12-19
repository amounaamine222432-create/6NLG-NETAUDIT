import copy,json,unittest
from pathlib import Path
from cisco_defaults.verdicts_final import run
from cisco_defaults.cli_review_v3 import digest
from audit_cli import check
F=Path(__file__).resolve().parent.parent/'fixture'
load=lambda n:json.loads((F/n).read_text())
class Lab(unittest.TestCase):
 def setUp(self):
  self.ir=load('02_normalisation_ir.json');self.p=load('lab_profile.json');self.kw=dict(partial_config=False,declare_complete=True,assume_ios15_defaults=True)
 def test_counts(self):
  r=run(self.ir,lab_profile=self.p,**self.kw);check(r);self.assertEqual(r['conditional_counts'],{'PASS':52,'FAIL':10,'UNKNOWN':0,'NOT_APPLICABLE':25})
 def test_strict_preserved(self):
  a=run(self.ir,**self.kw);b=run(self.ir,lab_profile=self.p,**self.kw);self.assertEqual([(x['cis_id'],x['status'],x['reason']) for x in a['controls']],[(x['cis_id'],x['status'],x['reason']) for x in b['controls']]);self.assertEqual(a['conditional_counts']['UNKNOWN'],13)
 def test_no_partial(self):
  with self.assertRaises(ValueError):run(self.ir,lab_profile=self.p)
 def test_no_mixed_evidence(self):
  with self.assertRaises(ValueError):run(self.ir,lab_profile=self.p,operational=self.p['operational'],**self.kw)
 def test_bad_digest(self):
  self.p['snapshot_sha256']='0'*64
  with self.assertRaises(ValueError):run(self.ir,lab_profile=self.p,**self.kw)
 def test_not_synthetic(self):
  self.p['synthetic']=False
  with self.assertRaises(ValueError):run(self.ir,lab_profile=self.p,**self.kw)
 def test_bad_policy(self):
  self.p['policy']['management_subnet']='192.168.200.0/24';self.p['policy']['urpf_interfaces']=['GigabitEthernet9/9'];r=run(self.ir,lab_profile=self.p,**self.kw);d={x['cis_id']:x for x in r['controls']};self.assertEqual(d['1.2.4']['conditional_status'],'UNKNOWN');self.assertEqual(d['3.1.4']['conditional_status'],'UNKNOWN')
 def test_labels(self):
  r=run(self.ir,lab_profile=self.p,**self.kw);self.assertFalse(r['completeness_verified']);self.assertTrue(r['synthetic_lab']);self.assertEqual(sum(str(x['conditional_source']).startswith('SYNTHETIC_LAB_') for x in r['controls']),13)
if __name__=='__main__':unittest.main()
