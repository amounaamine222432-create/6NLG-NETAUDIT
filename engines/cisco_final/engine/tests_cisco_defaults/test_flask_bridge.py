import unittest, json
from copy import deepcopy
from tests_cisco_defaults.test_aaa_candidate import canonical
from audit_engine.cis90_all import evaluate_cis90
from cisco_defaults.flask_bridge import attach_comparison, comparison_html

class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.ir=canonical()
        self.payload={'audit':evaluate_cis90(self.ir,partial_config=True),'downloads':{'ir_json':'/existing'}}
    def run_bridge(self): return attach_comparison(self.payload,self.ir,partial_config=True)
    def test_coverage(self): self.assertEqual(len(self.run_bridge()['candidate_comparison']['controls']),87)
    def test_official(self): self.assertEqual(self.run_bridge()['audit'],self.payload['audit'])
    def test_downloads(self): self.assertEqual(self.run_bridge()['downloads'],self.payload['downloads'])
    def test_immutability(self): old=deepcopy((self.ir,self.payload)); self.run_bridge(); self.assertEqual(old,(self.ir,self.payload))
    def test_counts(self): self.assertEqual(sum(self.run_bridge()['candidate_comparison']['summary']['candidate'].values()),87)
    def test_json(self): json.dumps(self.run_bridge()['candidate_comparison'])
    def test_mode(self): self.assertFalse(self.run_bridge()['candidate_comparison']['verdict_changes_authorized'])
    def test_invalid_ir(self):
        with self.assertRaises(ValueError): attach_comparison(self.payload,{},partial_config=True)
    def test_wrong_baseline(self):
        row=self.payload['audit']['automated'][0]; row['status']='FAIL' if row['status']!='FAIL' else 'PASS'
        with self.assertRaises(ValueError): self.run_bridge()
    def test_missing_control(self):
        self.payload['audit']['automated'].pop()
        with self.assertRaises(ValueError): self.run_bridge()
    def test_invalid_mode(self):
        with self.assertRaises(ValueError): attach_comparison(self.payload,self.ir,partial_config='false')
    def test_html_escape(self):
        report=self.run_bridge()['candidate_comparison']; report['controls'][0]['reason_code']='<script>alert(1)</script>'; html=comparison_html(report); self.assertNotIn('<script>',html); self.assertIn('&lt;script&gt;',html)
