import copy, io, json, unittest
import test_review_interface as fixtures
from test_review_interface import consolidate, requirements, document

class GuidedEngineTests(unittest.TestCase):
    def setUp(self):
        fixture=fixtures.ReviewInterfaceTests(); fixture.setUp(); self.initial=fixture.initial; self.merged=fixture.merged
        self.doc=document(requirements(self.merged)); self.doc.update(reviewer='TEST UNITAIRE',evidence_reference='FIXTURE SYNTHETIQUE')
    def measure(self,n):
        self.doc['measurements']['rsa_bits']=dict(value=n,coverage=True,reference='Fixture RSA',observation='Valeur fictive de test')
    def test_rsa_pass_and_fail(self):
        for n,expected in [(2048,'PASS'),(1024,'FAIL')]:
            self.measure(n); old=copy.deepcopy(self.merged);r=consolidate(self.initial,self.merged,self.doc);self.assertEqual(next(x['after'] for x in r['controls'] if x['cis_id']=='2.1.1.1.3'),expected);self.assertEqual(r['resolved'],1);self.assertEqual(self.merged,old)
    def test_incomplete_measurement(self):
        self.measure(2048);self.doc['measurements']['rsa_bits']['coverage']=False
        with self.assertRaises(ValueError):consolidate(self.initial,self.merged,self.doc)
    def test_scope_with_approved_exceptions(self):
        self.doc['scope']['tty']=False;self.doc['approved_exceptions']=['1.1.5','1.2.8'];r=consolidate(self.initial,self.merged,self.doc);self.assertEqual(r['resolved'],2)
    def test_expert_criterion(self):
        self.doc['reviewed_checks']['1.2.4']=dict(criterion_satisfied=True,applicable=True,coverage=True,reference='Fixture ACL',observation='Politique fictive vérifiée');r=consolidate(self.initial,self.merged,self.doc);self.assertEqual(r['resolved'],1)
    def test_note_only(self):
        self.doc['notes']['1.2.4']='Note seule';r=consolidate(self.initial,self.merged,self.doc);self.assertEqual(r['resolved'],0)

@unittest.skipIf(getattr(fixtures.ReviewHTTPTests,'__unittest_skip__',False),'Flask/TTP indisponibles')
class GuidedHTTPTests(unittest.TestCase):
    def setUp(self):
        fixture=fixtures.ReviewHTTPTests();fixture.setUp();self.client=fixture.client;self.url=fixture.url;self.headers=fixture.headers
    def test_preview_then_apply(self):
        d=self.client.get(self.url).json['template'];d.update(reviewer='Test',evidence_reference='Fixture');d['measurements']['rsa_bits']=dict(value=2048,coverage=True,reference='Fixture RSA',observation='Valeur fictive')
        def post(preview):return self.client.post(self.url,headers=self.headers,data={'mode':'document','verified':'true','preview':str(preview).lower(),'document':(io.BytesIO(json.dumps(d).encode()),'preuves.json')})
        with self.client.session_transaction() as s: before=list(s['reports'])
        p=post(True);self.assertEqual(p.status_code,200);self.assertTrue(p.json['preview']);self.assertEqual(p.json['downloads'],{});self.assertEqual(p.json['review']['resolved'],1)
        with self.client.session_transaction() as s:self.assertEqual(s['reports'],before)
        a=post(False);self.assertEqual(a.status_code,200);self.assertEqual(a.json['review'],p.json['review']);self.assertTrue(a.json['downloads'])
    def test_preview_requires_attestation(self):
        d=self.client.get(self.url).json['template'];r=self.client.post(self.url,headers=self.headers,data={'mode':'document','verified':'false','preview':'true','document':(io.BytesIO(json.dumps(d).encode()),'preuves.json')});self.assertEqual(r.status_code,422)
