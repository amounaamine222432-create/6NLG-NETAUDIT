import unittest
from datetime import datetime, timezone, timedelta
from cisco_defaults.evidence_resolver import observe_evidence

class TestEvidence(unittest.TestCase):
    def setUp(self):
        self.now=datetime(2026,11,28,tzinfo=timezone.utc)
        self.ir={'system':{'identity':{'hostname':'LAB'}}}
    def run_obs(self,cmd,raw,**kw):
        outputs={'show version':'LAB uptime is 1 day',cmd:raw}
        return observe_evidence(self.ir,outputs,collected_at=kw.get('at',self.now),now=self.now)
    def test_ssh(self):
        r=self.run_obs('show ip ssh','SSH Enabled - version 2.0\nAuthentication timeout: 120 secs; Authentication retries: 3')
        self.assertEqual(r['facts']['ssh_timeout_seconds']['value'],120)
        self.assertEqual(r['facts']['ssh_authentication_retries']['value'],3)
    def test_compat(self): self.assertEqual(self.run_obs('show ip ssh','SSH Enabled - version 1.99')['facts']['ssh_version']['value'],'1.99')
    def test_disabled(self): self.assertEqual(self.run_obs('show ip ssh','SSH Disabled')['facts']['ssh_version']['value'],'disabled')
    def test_conflict(self): self.assertEqual(self.run_obs('show ip ssh','Authentication retries: 3\nAuthentication retries: 5')['facts']['ssh_authentication_retries']['status'],'CONFLICT')
    def test_rsa(self): self.assertEqual(self.run_obs('show crypto key mypubkey rsa','Key size: 2048 bits')['facts']['rsa_modulus_bits']['value'],2048)
    def test_rsa_unknown(self): self.assertIsNone(self.run_obs('show crypto key mypubkey rsa','ABCD')['facts']['rsa_modulus_bits']['value'])
    def test_logging(self): self.assertIs(self.run_obs('show logging','Syslog logging: disabled')['facts']['logging_enabled']['value'],False)
    def test_logging_missing(self): self.assertIsNone(self.run_obs('show logging','Other output')['facts']['logging_enabled']['value'])
    def test_stale(self): self.assertFalse(self.run_obs('show logging','Syslog logging: enabled',at=self.now-timedelta(days=2))['facts'])
    def test_future(self): self.assertFalse(self.run_obs('show logging','Syslog logging: enabled',at=self.now+timedelta(seconds=1))['facts'])
    def test_identity(self): self.assertFalse(self.run_obs('show version','OTHER uptime is 1 day')['hostname_verified'])
    def test_error(self): self.assertEqual(self.run_obs('show logging','% Invalid input')['commands']['show logging'],'BLOCKED')
    def test_pagination(self): self.assertFalse(self.run_obs('show logging','Syslog logging: enabled\n--More--')['facts'])
    def test_line(self): self.assertEqual(self.run_obs('show line','VTY')['commands']['show line'],'REQUIRES_SCOPED_REVIEW')
    def test_snmp(self): self.assertFalse(self.run_obs('show snmp user','User name: SECRET')['facts'])
    def test_ntp(self): self.assertFalse(self.run_obs('show ntp associations','No associations')['facts'])
    def test_interface(self): self.assertFalse(self.run_obs('show ip interface brief','Gi0/0')['facts'])
    def test_no_raw(self): self.assertNotIn('SECRET',str(self.run_obs('show snmp user','User name: SECRET')))
    def test_no_activation(self): self.assertFalse(self.run_obs('show logging','Syslog logging: enabled')['automatic_application'])
    def test_unknown_command(self):
        with self.assertRaises(ValueError): self.run_obs('show anything','x')
