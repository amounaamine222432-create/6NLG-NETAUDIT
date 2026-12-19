import unittest, json, tempfile
from pathlib import Path
from copy import deepcopy
from unittest.mock import patch
from cisco_defaults.evaluators_final import run, main
from cisco_defaults.integration_contract import prepare_snapshot
from cisco_defaults.cli_review_v3 import digest
from tests_cisco_defaults.test_aaa_candidate import canonical
from tests_cisco_defaults import test_final_engine as fixtures

class DirectTests(unittest.TestCase):
    def setUp(self):self.ir=canonical(); self.s=self.ir['system']
    def row(self,cid,**kw):return next(x for x in run(self.ir,**kw)['controls'] if x['cis_id']==cid)['status']
    def att(self,ids=(),scope=None,exceptions=()):return dict(snapshot_sha256=digest(prepare_snapshot(self.ir)),reviewer='test fixture',evidence_reference='synthetic test fixture',verified_inventory=list(ids),verified_scope=scope or {},approved_exceptions=list(exceptions))
    def test_empty_and_coverage(self):
        before=deepcopy(self.ir);r=run(self.ir);self.assertEqual(r['counts']['UNKNOWN'],87);self.assertEqual(len({x['cis_id'] for x in r['controls']}),87);self.assertEqual(len(r['manual_controls']),3);self.assertEqual(before,self.ir)
    def test_no_candidates(self):
        with patch('cisco_defaults.final_engine.review_v3',side_effect=AssertionError),patch('cisco_defaults.cli_review_v3.review',side_effect=AssertionError),patch('cisco_defaults.cli_review_v3.evaluate_guarded_candidates',side_effect=AssertionError):self.assertEqual(len(run(self.ir)['controls']),87)
    def test_aaa(self):
        self.s['aaa']['enabled']=False;self.assertEqual(self.row('1.1.1'),'FAIL');self.assertEqual(self.row('1.1.7'),'FAIL');self.s['aaa']['enabled']=True;self.assertEqual(self.row('1.1.1'),'PASS')
    def test_vty(self):
        self.s['management']['lines']=[dict(name='vty 0 4',allowed_transports=['ssh'],transport_input_removed=False)];self.assertEqual(self.row('1.2.2'),'UNKNOWN');self.assertEqual(self.row('1.2.2',partial_config=False,attestation=self.att(['1.2.2'])),'PASS');self.s['management']['lines'][0]['allowed_transports']=['telnet'];self.assertEqual(self.row('1.2.2'),'FAIL')
    def test_overlap(self):
        self.s['management']['lines']=[dict(name='vty 0 4',allowed_transports=['ssh']),dict(name='vty 2 4',allowed_transports=['telnet'])];self.assertEqual(self.row('1.2.2'),'UNKNOWN')
    def test_timeout(self):
        self.s['management']['lines']=[dict(name='vty 0 4',idle_timeout_seconds=0)];self.assertEqual(self.row('1.2.9'),'FAIL');self.s['management']['lines'][0]['idle_timeout_seconds']=600;self.assertEqual(self.row('1.2.10',partial_config=False,attestation=self.att(['1.2.10'])),'PASS')
    def test_banners(self):
        self.s['identity']['banners']=[dict(type='login',text_present=True)];self.assertEqual(self.row('1.3.2'),'PASS');self.assertEqual(self.row('1.3.1'),'UNKNOWN');self.assertEqual(self.row('1.3.1',partial_config=False,attestation=self.att(['1.3.1'])),'FAIL')
    def test_password(self):
        self.s['aaa']['local_users']=[dict(username='u')];self.assertEqual(self.row('1.4.3'),'UNKNOWN');self.s['aaa']['local_users'][0].update(credential_configured=True,credential_type='password:0');self.assertEqual(self.row('1.4.3'),'FAIL')
    def test_snmp(self):
        self.s['snmp']['communities']=[dict(access='rw',weak_default_kind='public')];self.assertEqual(self.row('1.5.3'),'FAIL');self.assertEqual(self.row('1.5.4'),'FAIL');self.s['snmp']['enabled']=False;self.assertEqual(self.row('1.5.4'),'UNKNOWN')
    def test_ssh(self):
        self.s['management']['ssh']['timeout_seconds']=30;self.assertEqual(self.row('2.1.1.1.4'),'PASS');self.s['management']['ssh']['timeout_seconds']=120;self.assertEqual(self.row('2.1.1.1.4'),'FAIL');self.assertEqual(self.row('2.1.1.1.3'),'UNKNOWN')
    def test_services(self):
        self.s['ip_services']['dhcp_service_enabled']=True;self.assertEqual(self.row('2.1.4'),'FAIL');self.s['ip_services']['dhcp_service_enabled']=False;self.assertEqual(self.row('2.1.4'),'PASS')
    def test_logging(self):
        self.s['logging'].update(buffered_enabled=True,buffer_size_bytes=16384,console_severity='critical');self.assertEqual(self.row('2.2.2'),'PASS');self.assertEqual(self.row('2.2.3'),'PASS');self.s['logging']['buffered_enabled']=False;self.assertEqual(self.row('2.2.2'),'FAIL')
    def test_ntp(self):
        self.s['ntp'].update(servers=[dict(address='192.0.2.60',authentication_key_id=1)],authentication_keys=[dict(key_id=1,algorithm='md5',secret_configured=True)]);self.assertEqual(self.row('2.3.1.4'),'UNKNOWN');self.assertEqual(self.row('2.3.1.4',partial_config=False,attestation=self.att(['2.3.1.4'])),'FAIL');self.s['ntp']['trusted_key_ids']=[1];self.assertEqual(self.row('2.3.1.4',partial_config=False,attestation=self.att(['2.3.1.4'])),'PASS')
    def test_source(self):
        self.s['logging']['source_interface']='Loopback0';self.assertEqual(self.row('2.2.7'),'UNKNOWN');self.ir['interfaces']=[dict(name='Loopback0',kind='loopback')];self.assertEqual(self.row('2.2.7'),'PASS');self.s['ntp']['source_interface']='Loopback0';self.assertEqual(self.row('2.4.3'),'PASS')
    def test_network(self):
        self.s['ip_services']['source_routing']=False;self.assertEqual(self.row('3.1.1'),'PASS');self.ir['interfaces']=[dict(name='Tunnel0',kind='tunnel')];self.assertEqual(self.row('3.1.3'),'FAIL')
    def test_bgp(self):
        self.ir['routing']['bgp']=[dict(local_as=65001,neighbors=[dict(peer='192.0.2.1',authentication=dict(secret_configured=True))])];self.assertEqual(self.row('3.3.4.1'),'UNKNOWN');self.assertEqual(self.row('3.3.4.1',partial_config=False,attestation=self.att(['3.3.4.1'])),'PASS')
    def test_na(self):
        self.assertEqual(self.row('3.3.4.1',attestation=self.att(scope={'bgp':False},exceptions=['3.3.4.1'])),'NOT_APPLICABLE')
    def test_operational(self):
        f=fixtures.FinalTests();f.setUp();self.ir=f.ir;self.assertEqual(self.row('2.1.1.1.4',operational=f.op()),'FAIL');self.ir['system']['management']['ssh']['timeout_seconds']=30;self.assertEqual(self.row('2.1.1.1.4',operational=f.op()),'UNKNOWN')
    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);f=p/'ir.json';f.write_text(json.dumps(self.ir));main(['--ir',str(f),'--out',str(p/'out')]);self.assertEqual(len(json.loads((p/'out'/'complete.json').read_text())['controls']),87)
if __name__=='__main__':unittest.main()
