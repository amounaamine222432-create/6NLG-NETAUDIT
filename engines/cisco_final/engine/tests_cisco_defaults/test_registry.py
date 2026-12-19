import unittest, json, tempfile
from pathlib import Path
from cisco_defaults import Registry
class TestRegistry(unittest.TestCase):
    def setUp(self): self.r=Registry()
    def test_count(self): self.assertEqual(len(self.r),87)
    def test_unique(self): self.assertEqual(len(set(self.r.ids())),87)
    def test_blocked(self): self.assertTrue(all(self.r.get(i)['automatic_application'] is False for i in self.r.ids()))
    def test_verdicts(self): self.assertTrue(all(set(self.r.get(i)['verdicts'])=={'PASS','FAIL','UNKNOWN','NOT_APPLICABLE'} for i in self.r.ids()))
    def test_candidates(self):
        for i,v in [('2.1.1.1.4',120),('2.1.1.1.5',3),('1.2.7',600),('2.2.1',True)]: self.assertEqual(self.r.get(i)['candidate_default'],v)
    def test_copy(self):
        x=self.r.get('1.1.1'); x['automatic_application']=True; self.assertIs(self.r.get('1.1.1')['automatic_application'],False)
    def test_unknown_id(self):
        with self.assertRaises(KeyError): self.r.get('invalid')
    def test_reject_activation(self):
        data={'schema_version':1,'mode':'OBSERVATION_ONLY','controls':[self.r.get(i) for i in self.r.ids()]}; data['controls'][0]['automatic_application']=True
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'registry.json'; p.write_text(json.dumps(data));
            with self.assertRaises(ValueError): Registry(p)
if __name__=='__main__': unittest.main()
