import json, unittest
from pathlib import Path
from io import BytesIO
from unittest.mock import patch
from admin_review.core import baseline
from audit_engine.cis90_all import evaluate_cis90
from cisco_defaults.integration_contract import prepare_snapshot
try:
    import flask
except ImportError:
    flask = None
IR = json.loads(Path('phase5_validation/corpus/ir/IR04-DIAGNOSTIC.json').read_text())
class ModeCore(unittest.TestCase):
    def test_reference_modes(self):
        partial=baseline(IR,False,False); complete=baseline(IR,True,True)
        self.assertEqual(partial['conditional_counts']['UNKNOWN'],76)
        self.assertEqual(complete['conditional_counts'],dict(PASS=19,FAIL=23,UNKNOWN=30,NOT_APPLICABLE=15))
        self.assertEqual(partial['counts'],complete['counts'])
        self.assertEqual(len(evaluate_cis90(prepare_snapshot(IR),partial_config=False)['automated']),87)
@unittest.skipUnless(flask,'Flask required')
class ModeWeb(unittest.TestCase):
    def test_views_and_export(self):
        from webapp_cis90_v2.app import create_app
        c=create_app({'TESTING':True}).test_client(); self.assertEqual(c.get('/').status_code,200)
        with c.session_transaction() as s: csrf=s['csrf']
        h={'X-CSRF-Token':csrf}
        for complete,defaults in [('false','false'),('true','false'),('true','true')]:
            with patch('webapp_cis90_v2.app.pipeline',return_value=({'records':[],'unmatched_lines':[],'record_count':0,'unmatched_count':0},IR)) as pipe:
                r=c.post('/api/stage/audit',data={'file':(BytesIO(b'hostname LAB'),'r.cfg'),'complete':complete,'defaults':defaults},headers=h)
                self.assertEqual(r.status_code,200,r.get_data(as_text=True)); self.assertEqual(pipe.call_count,1)
            j=r.get_json(); expected=baseline(IR,complete=='true',defaults=='true');self.assertEqual(j['conditional_counts'],expected['conditional_counts']);self.assertEqual(j['strict_counts'],expected['counts'])
            hist=c.get(j['downloads']['historical_json']);self.assertEqual(hist.status_code,200);self.assertEqual(hist.get_json()['counts'],j['historical']['counts'])
            self.assertEqual(c.get(j['downloads']['native_json']).get_json(),expected)
