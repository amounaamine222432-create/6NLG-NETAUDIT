import copy
import unittest
from webapp_cis90_v2 import two_phase_reports as r

def pack(name='R-LAB',audit=True):
    p={'filename':name+'.cfg','sha256':'abc','source':'hostname '+name+'\n!\n<unsafe>', 'parsing':{'record_count':1,'unmatched_count':0,'records':[{'line':1,'family':'services','rule':'hostname','values':{'hostname':name}}]},'ir':{'system':{'identity':{'hostname':name},'management':{'ssh':{'version':2,'enabled':False}},'snmp':{'users':None}},'routing':{'ospf':None},'interfaces':[]}}
    if audit:
        p['audit']={'counts':{'PASS':0,'FAIL':0,'UNKNOWN':1,'NOT_APPLICABLE':0},'automated':[{'cis_id':'2.1.1.1.3','title':'RSA','status':'UNKNOWN','strict_status':'UNKNOWN','reason':'Non observée','ir_paths':['system.management.ssh.rsa_modulus_bits']}],'scope_warning':'Partiel','manual':['3.1.2']};p['requests']={'controls':[{'cis_id':'2.1.1.1.3','cfg_request':'Collecter preuve','other_evidence':[{'question':'Taille RSA'}]}]}
    return p
class FiveReports(unittest.TestCase):
    def test_exact_five(self):self.assertEqual(len(r.KINDS),5);self.assertEqual(len(set(r.KINDS)),5)
    def test_initial_only(self):
        for k in r.KINDS:
            out=r.render(k,{'initial':pack()});self.assertIn('R-LAB',out);self.assertNotIn('PHASE 3',out);self.assertIn('<!doctype html>',out)
    def test_config_escape(self):
        out=r.render(r.KINDS[0],{'initial':pack()});self.assertIn('&lt;unsafe&gt;',out);self.assertNotIn('<unsafe>',out)
    def test_parsing_only(self):
        out=r.render(r.KINDS[1],{'initial':pack()});self.assertIn('Règle TTP',out);self.assertNotIn('Verdict',out.split('<script>')[0])
    def test_ir_only(self):
        out=r.render(r.KINDS[2],{'initial':pack()});self.assertIn('Administration et accès',out);self.assertIn('Non',out);self.assertNotIn('<summary>SNMP</summary>',out)
    def test_audit_filters(self):
        out=r.render(r.KINDS[3],{'initial':pack(),'supplementary':pack(audit=False)});self.assertIn('data-status',out);self.assertIn('data-family',out);self.assertIn('aucun audit indépendant',out);self.assertIn('Taille RSA',out)
    def test_blocked_fusion(self):
        out=r.render(r.KINDS[-1],{'initial':pack(),'supplementary':pack(audit=False)},{'merge':{'status':'BLOCKED','events':[],'conflicts':[{'action':'CONFLICT'}]}});self.assertIn('Fusion bloquée',out);self.assertNotIn('Matrice des transitions',out);self.assertIn('CONFLICT',out)
    def test_successful_fusion(self):
        p=pack();c={'before':p['audit']['counts'],'after':p['audit']['counts'],'before_complete':False,'after_complete':True,'transitions':{'UNKNOWN -> UNKNOWN':1},'resolved':0,'new_unknown':0,'controls':[]};f={'merge':{'status':'MERGED','events':[],'conflicts':[]},'comparison':c};out=r.render(r.KINDS[-1],{'initial':p,'merged':copy.deepcopy(p)},f);self.assertIn('Évolution initiale / fusionnée',out);self.assertIn('Effet de la fusion',out)
    def test_no_mutation(self):
        data={'initial':pack()};before=copy.deepcopy(data)
        for k in r.KINDS:r.render(k,data)
        self.assertEqual(data,before)

# New HTTP contract replaces the old ZIP/JSON/documentary endpoint tests.
import importlib.util, io
@unittest.skipUnless(importlib.util.find_spec('flask') and importlib.util.find_spec('ttp'),'Flask/TTP indisponibles')
class FiveReportsHTTP(unittest.TestCase):
    def test_flow(self):
        from webapp_cis90_v2.app import create_app
        app=create_app({'TESTING':True});c=app.test_client();c.get('/')
        with c.session_transaction() as sess:h={'X-CSRF-Token':sess['csrf']}
        base=b'hostname R-LAB\n!\nip ssh version 2\n!\nend\n'
        extra=b'hostname R-LAB\n!\nip ssh time-out 60\n!\nend\n'
        a=c.post('/api/stage/audit',headers=h,data={'file':(io.BytesIO(base),'base.cfg'),'complete':'false','defaults':'false'});self.assertEqual(a.status_code,200);a=a.json
        self.assertEqual(set(a['downloads']),set(r.KINDS))
        b=c.post('/api/fusion/'+a['identifier'],headers=h,data={'initial':(io.BytesIO(base),'base.cfg'),'file':(io.BytesIO(extra),'extra.cfg'),'same_snapshot':'true','merged_complete':'true','defaults':'false'});self.assertEqual(b.status_code,200);b=b.json
        self.assertEqual(set(b['downloads']),set(r.KINDS));self.assertEqual(b['merge']['status'],'MERGED')
        for url in b['downloads'].values():self.assertEqual(c.get(url).status_code,200,url)
        self.assertEqual(c.get('/api/review/'+b['fusion_id']).status_code,404)
        self.assertEqual(c.get('/reports/'+b['fusion_id']+'/bundle_zip').status_code,404)
        other=app.test_client();self.assertEqual(other.get(b['downloads']['audit_html']).status_code,404)

if __name__=='__main__':unittest.main()
