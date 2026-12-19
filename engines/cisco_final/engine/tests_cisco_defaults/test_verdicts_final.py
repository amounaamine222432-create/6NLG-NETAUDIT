import unittest,json,tempfile
from pathlib import Path
from copy import deepcopy
from cisco_defaults.verdicts_final import run,main
from cisco_defaults.evaluators_final import run as strict_run
from tests_cisco_defaults.test_aaa_candidate import canonical

class VerdictTests(unittest.TestCase):
    def setUp(self):
        self.ir=canonical();self.ir['device']['software_version']='15.4';self.s=self.ir['system']
    def rows(self,**kw):return {r['cis_id']:r for r in run(self.ir,**kw)['controls']}
    def complete(self,defaults=False):return self.rows(partial_config=False,declare_complete=True,assume_ios15_defaults=defaults)
    def test_strict_identical(self):
        expected=strict_run(self.ir);before=deepcopy(self.ir);r=run(self.ir)
        self.assertEqual(r['counts'],expected['counts']);self.assertEqual(r['conditional_counts'],expected['counts']);self.assertEqual(before,self.ir)
        self.assertEqual(len(r['controls']),87);self.assertEqual(len(r['manual_controls']),3)
    def test_declaration_not_proof(self):
        r=run(self.ir,partial_config=False,declare_complete=True)
        self.assertFalse(r['completeness_verified']);self.assertFalse(r['attestation_authenticated']);self.assertFalse(r['verdict_changes_authorized']);self.assertEqual(r['counts']['UNKNOWN'],87)
        self.assertTrue(any(x['conditional_only'] for x in r['controls']))
    def test_no_declaration(self):self.assertEqual(run(self.ir,partial_config=False)['conditional_changes'],0)
    def test_partial_rejects(self):
        with self.assertRaises(ValueError):run(self.ir,declare_complete=True)
        with self.assertRaises(ValueError):run(self.ir,partial_config=False,assume_ios15_defaults=True)
    def test_wrong_version(self):
        self.ir['device']['software_version']='16.1'
        with self.assertRaises(ValueError):self.complete(True)
    def test_banners(self):
        r=self.complete()['1.3.1'];self.assertEqual((r['status'],r['conditional_status']),('UNKNOWN','FAIL'));self.assertTrue(r['conditional_only']);self.assertTrue(r['conditional_source']);self.assertTrue(r['assumptions'])
        self.s['identity']['banners']=[dict(type='exec',text_present=True)];r=self.complete()['1.3.1'];self.assertEqual(r['status'],'PASS');self.assertFalse(r['conditional_only'])
    def test_accounting_missing(self):
        self.s['aaa']['enabled']=True;self.assertEqual(self.complete()['1.1.7']['conditional_status'],'FAIL')
    def test_vty_coverage(self):
        self.s['management']['lines']=[dict(name='vty 0 4',allowed_transports=['ssh'])];self.assertEqual(self.complete()['1.2.2']['conditional_status'],'PASS');self.assertEqual(self.rows()['1.2.2']['status'],'UNKNOWN')
    def test_vty_violation(self):
        self.s['management']['lines']=[dict(name='vty 0 4',allowed_transports=['telnet'])];r=self.complete()['1.2.2'];self.assertEqual(r['status'],'FAIL');self.assertFalse(r['conditional_only'])
    def test_overlap(self):
        self.s['management']['lines']=[dict(name='vty 0 4',allowed_transports=['ssh']),dict(name='vty 2 4',allowed_transports=['ssh'])];self.assertEqual(self.complete(True)['1.2.2']['conditional_status'],'UNKNOWN')
    def test_timeout(self):
        self.s['management']['lines']=[dict(name='vty 0 4')];self.assertEqual(self.complete()['1.2.9']['conditional_status'],'UNKNOWN');self.assertEqual(self.complete(True)['1.2.9']['conditional_status'],'PASS');self.s['management']['lines'][0]['idle_timeout_seconds']=0;self.assertEqual(self.complete(True)['1.2.9']['conditional_status'],'FAIL')
    def test_default_candidate(self):
        self.assertEqual(self.complete()['2.1.4']['conditional_status'],'UNKNOWN');self.assertEqual(self.complete(True)['2.1.4']['conditional_status'],'FAIL');self.assertEqual(self.complete(True)['2.1.5']['conditional_status'],'PASS');self.s['ip_services']['dhcp_service_enabled']=False;self.assertEqual(self.complete(True)['2.1.4']['status'],'PASS')
    def test_platform_ambiguous(self):
        for cid in ('2.1.2','2.1.3','2.1.8','2.2.1','2.1.1.1.3','2.1.1.1.4'):
            self.assertEqual(self.complete(True)[cid]['conditional_status'],'UNKNOWN')
    def test_ntp(self):
        self.s['ntp']['servers']=[dict(address='192.0.2.60')];self.assertEqual(self.complete()['2.3.1.4']['conditional_status'],'FAIL');self.assertEqual(self.rows()['2.3.1.4']['status'],'UNKNOWN')
    def test_protocol_absent(self):
        self.assertEqual(self.complete()['3.3.4.1']['conditional_status'],'NOT_APPLICABLE');self.assertEqual(self.rows()['3.3.4.1']['status'],'UNKNOWN')
        self.ir['routing']['bgp']=[dict(local_as=65001,neighbors=[dict(peer='192.0.2.1')])];self.assertEqual(self.complete()['3.3.4.1']['conditional_status'],'UNKNOWN')
    def test_hardware_and_intent_unknown(self):
        r=self.complete(True)
        for cid in ('1.2.3','1.5.1','1.5.10','2.4.4','3.1.4'):self.assertEqual(r[cid]['conditional_status'],'UNKNOWN')
    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);f=p/'ir.json';f.write_text(json.dumps(self.ir));main(['--ir',str(f),'--out',str(p/'out'),'--declare-complete','--assume-ios15-defaults']);a=json.loads((p/'out'/'partial.json').read_text());b=json.loads((p/'out'/'complete.json').read_text());self.assertEqual(a['conditional_changes'],0);self.assertGreater(b['conditional_changes'],0)
if __name__=='__main__':unittest.main()
