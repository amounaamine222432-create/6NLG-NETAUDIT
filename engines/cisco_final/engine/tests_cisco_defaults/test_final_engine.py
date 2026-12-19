import unittest, tempfile, json
from pathlib import Path
from copy import deepcopy
from datetime import datetime,timezone
from cisco_defaults.final_engine import run_final, main, DEFAULTS
from cisco_defaults.cli_review_v3 import digest
from cisco_defaults.integration_contract import prepare_snapshot
from tests_cisco_defaults.test_aaa_candidate import canonical

class FinalTests(unittest.TestCase):
    def setUp(self):
        self.ir=canonical(); self.s=self.ir['system']; self.s['identity']['hostname']='R-LAB'; self.s['aaa']['enabled']=True
    def result(self,**kw): return run_final(self.ir,**kw)
    def row(self,cid,**kw): return next(r for r in self.result(**kw)['controls'] if r['cis_id']==cid)
    def att(self,ids=(),scope=None,exceptions=()): return dict(snapshot_sha256=digest(prepare_snapshot(self.ir)),reviewer='synthetic fixture',evidence_reference='synthetic fixture',verified_inventory=list(ids),verified_scope=scope or {},approved_exceptions=list(exceptions))
    def op(self,timeout=120, retries=3, host='R-LAB'):
        now=datetime.now(timezone.utc)
        return dict(snapshot_sha256=digest(prepare_snapshot(self.ir)),collected_at=now.isoformat(),outputs={'show version':host+' uptime is 1 day','show ip ssh':f'SSH Enabled - version 2.0\nAuthentication timeout: {timeout} secs; Authentication retries: {retries}'})
    def default(self,cid):
        self.ir['device'].update(platform='synthetic lab platform',software_version='15.4(3)M')
        return dict(snapshot_sha256=digest(prepare_snapshot(self.ir)),platform=self.ir['device']['platform'],software_version=self.ir['device']['software_version'],os_family='ios',reviewer='synthetic fixture',approvals={cid:dict(source_url=DEFAULTS[cid][3],scope_reviewed=True,absence_verified=True,cis_effective_value_accepted=True)})
    def test_coverage_immutable(self):
        before=deepcopy(self.ir); r=self.result(); self.assertEqual(self.ir,before); self.assertEqual(len(r['controls']),87); self.assertEqual(len(r['manual_controls']),3); self.assertFalse(r['automatic_application']); self.assertTrue(all(x['retained_verdict']==x['baseline_verdict'] for x in r['controls']))
    def test_vty_complete(self):
        self.s['management']['lines']=[dict(name='vty 0 4',allowed_transports=['ssh'],transport_input_removed=False)]
        self.assertEqual(self.row('1.2.2')['final_verdict'],'UNKNOWN'); self.assertEqual(self.row('1.2.2',partial_config=False,attestation=self.att(['1.2.2']))['final_verdict'],'PASS')
    def test_vty_bad(self):
        self.s['management']['lines']=[dict(name='vty 0 4',allowed_transports=['telnet'],transport_input_removed=False)]
        self.assertEqual(self.row('1.2.2')['final_verdict'],'FAIL')
    def test_vty_overlap(self):
        self.s['management']['lines']=[dict(name='vty 0 4',allowed_transports=['ssh']),dict(name='vty 2 4',allowed_transports=['telnet'])]
        self.assertEqual(self.row('1.2.2')['final_verdict'],'UNKNOWN')
    def test_default_no_attestation(self):
        d=self.default('2.1.1.1.4'); self.assertEqual(self.row('2.1.1.1.4',partial_config=False,defaults=d)['final_verdict'],'UNKNOWN')
    def test_default_approved(self):
        d=self.default('2.1.1.1.4'); r=self.row('2.1.1.1.4',partial_config=False,defaults=d,attestation=self.att(['2.1.1.1.4'])); self.assertEqual(r['final_verdict'],'FAIL'); self.assertEqual(r['effective_default'],120)
    def test_default_scope_mismatch(self):
        d=self.default('2.1.1.1.4'); d['platform']='other'; self.assertRaises(ValueError,self.result,defaults=d)
    def test_explicit_over_default(self):
        self.s['management']['ssh']['timeout_seconds']=30; d=self.default('2.1.1.1.4'); r=self.row('2.1.1.1.4',partial_config=False,defaults=d,attestation=self.att(['2.1.1.1.4'])); self.assertEqual(r['final_verdict'],'PASS'); self.assertIsNone(r['effective_default'])
    def test_operational(self):
        op=self.op(); r=self.result(operational=op); rows={x['cis_id']:x for x in r['controls']}; self.assertEqual(rows['2.1.1.1.4']['final_verdict'],'FAIL'); self.assertEqual(rows['2.1.1.1.5']['final_verdict'],'PASS')
    def test_operational_wrong_host(self): self.assertEqual(self.row('2.1.1.1.4',operational=self.op(host='OTHER'))['final_verdict'],'UNKNOWN')
    def test_operational_conflict(self):
        self.s['management']['ssh']['timeout_seconds']=30; self.assertEqual(self.row('2.1.1.1.4',operational=self.op())['final_verdict'],'UNKNOWN')
    def test_na(self): self.assertEqual(self.row('3.3.4.1',attestation=self.att(scope={'bgp':False},exceptions=['3.3.4.1']))['final_verdict'],'NOT_APPLICABLE')
    def test_credential_missing_not_fail(self):
        self.s['aaa']['local_users']=[dict(username='u')]; self.assertEqual(self.row('1.4.3')['final_verdict'],'UNKNOWN')
    def test_credential_password(self):
        self.s['aaa']['local_users']=[dict(username='u',credential_configured=True,credential_type='password:0')]; self.assertEqual(self.row('1.4.3')['final_verdict'],'FAIL')
    def test_cli(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t); f=p/'ir.json'; f.write_text(json.dumps(self.ir)); main(['--ir',str(f),'--out',str(p/'out'),'--mode','both']); self.assertEqual(len(json.loads((p/'out'/'complete.json').read_text())['controls']),87)
if __name__=='__main__': unittest.main()
