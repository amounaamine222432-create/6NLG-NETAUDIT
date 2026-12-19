import unittest, json, copy, zipfile
from pathlib import Path
from collections import Counter
import importlib.util
spec=importlib.util.spec_from_file_location("adaptive_reports_under_test",Path(__file__).resolve().parent/"webapp_cis90_v2/adaptive_reports.py")
a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)

class AdaptiveReportTests(unittest.TestCase):
    def test_false_zero_empty(self):
        self.assertEqual(a.flat({'missing':None,'off':False,'n':0,'transport':[]}),[('off',False),('n',0),('transport','Liste vide explicite')])
    def test_adaptive(self):
        ir={'system':{'identity':{'hostname':'R'},'aaa':{'enabled':None},'ip_services':{'cdp':False}},'routing':{'ospf':[{'identifier':'10'}],'bgp':None}}
        p={'records':[{'family':'ospf'}],'record_count':1};before=copy.deepcopy(ir);h=a.technical(ir,p)
        self.assertIn('<h2>OSPF</h2>',h);self.assertNotIn('<h2>BGP</h2>',h);self.assertNotIn('<h2>AAA</h2>',h);self.assertIn('cdp',h);self.assertEqual(ir,before)
    def test_escape(self):
        self.assertNotIn('<script>',a.technical({'system':{'identity':{'hostname':'<script>'}}},{},'<script>'))
    def test_matrix(self):
        self.assertEqual(a.matrix({'UNKNOWN -> PASS':2}).count('<tr>'),5)
    def test_comparison(self):
        c=dict(before=dict(PASS=1,FAIL=2,UNKNOWN=84,NOT_APPLICABLE=0),after=dict(PASS=12,FAIL=18,UNKNOWN=42,NOT_APPLICABLE=15),before_complete=False,after_complete=True,transitions={},resolved=42,new_unknown=0,controls=[])
        h=a.comparison(c);self.assertIn('42 UNKNOWN résolus',h);self.assertIn('non isolé',h);self.assertNotIn('<pre>',h)
    def test_blocked(self):
        h=a.merge_report(dict(status='BLOCKED',events=[],conflicts=[{'action':'conflict','line':3}]))
        self.assertIn('BLOCKED',h);self.assertIn('Conflits et blocages',h);self.assertNotIn('Provenance des lignes',h)
    def test_audit_exhaustive(self):
        rows=[dict(cis_id=str(i),title='test',status='PASS',reason='test') for i in range(87)];h=a.audit_report(dict(automated=rows))
        self.assertIn('Annexe — contrôles exhaustifs',h);self.assertEqual(h.count('<td>PASS</td>'),87);self.assertNotIn('<h2>Informations manquantes</h2>',h)
    def test_final_empty(self):
        c=dict(PASS=1,FAIL=0,UNKNOWN=1,NOT_APPLICABLE=0);r=dict(simulation=False,review_status='EMPTY',hostname='R',after_counts=c,before_counts=c,initial_counts=c,initial_complete=False,merged_complete=True,resolved=0,new_unknown=0,transitions={},controls=[dict(cis_id='1',title='T',initial='UNKNOWN',before='UNKNOWN',after='UNKNOWN',reason='R',origin='O',source='S',documentary_evidence=[],assumptions=[])],limitations=[],manual_controls=[],binding=dict(config_sha256='a'*64,audit_sha256='b'*64))
        h=a.final_report(r);self.assertIn('Aucune preuve renseignée',h);self.assertNotIn('<h2>Provenance déclarée</h2>',h);self.assertIn('CFG brut analysé',h)
    def test_static_consolidated(self):
        c=dict(PASS=1,FAIL=0,UNKNOWN=0,NOT_APPLICABLE=0)
        p=dict(audit=dict(counts=c,automated=[dict(cis_id='1',title='T',status='PASS',reason='R')]),ir={'system':{'identity':{'hostname':'R'}}},filename='r.cfg',sha256='a'*64)
        h=a.static_final(p);self.assertIn('Revue documentaire non réalisée',h);self.assertNotIn('<h2>Informations manquantes</h2>',h);self.assertNotIn('<h2>Audit initial et fusion</h2>',h)
        h=a.static_final(p,p,dict(transitions={'PASS -> PASS':1},before_complete=False,after_complete=True));self.assertIn('Audit initial et fusion',h);self.assertIn('non isolé',h)
if __name__=='__main__':unittest.main()
