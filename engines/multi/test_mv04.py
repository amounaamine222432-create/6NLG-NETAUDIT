import unittest,json
from pathlib import Path
import jsonschema
from mv04 import evaluate, RULES
ROOT=Path(__file__).parent
J='TMA-JUNIPER-JUNOS-'; F='TMA-FORTIGATE-'
def verdict(text,id):return next(r for r in evaluate(text)[2] if r['id']==id)['verdict']
def j(line):return 'set system host-name R\n'+line+'\n'
def f(body):return 'config system global\n'+body+'\nend\n'
class TestMV04(unittest.TestCase):
 def test_counts_schema(self):
  for p in (ROOT/'samples').rglob('*.txt'):
   ir,d,rows=evaluate(p.read_text());jsonschema.validate(ir,json.loads((ROOT/'reference/router_contract_v1.schema.json').read_text()));self.assertEqual(len(rows),178 if d['vendor']=='juniper' else 64);self.assertEqual(len(rows),len(set(r['id'] for r in rows)))
 def test_ssh_pass(self):self.assertEqual(verdict(j('set system services ssh protocol-version v2'),J+'6.10.1.2'),'PASS')
 def test_ssh_fail(self):self.assertEqual(verdict(j('set system services ssh protocol-version v1'),J+'6.10.1.2'),'FAIL')
 def test_ssh_missing(self):self.assertEqual(verdict(j(''),J+'6.10.1.2'),'UNKNOWN')
 def test_ssh_conflict(self):self.assertEqual(verdict(j('set system services ssh protocol-version v1\nset system services ssh protocol-version v2'),J+'6.10.1.2'),'UNKNOWN')
 def test_ssh_inactive(self):self.assertEqual(verdict(j('set system services ssh protocol-version v2\ndeactivate system services ssh'),J+'6.10.1.2'),'UNKNOWN')
 def test_inheritance(self):self.assertEqual(verdict(j('set system services ssh protocol-version v2\nset apply-groups G'),J+'6.10.1.2'),'UNKNOWN')
 def test_telnet_violation(self):self.assertEqual(verdict(j('set system services telnet'),J+'6.10.6'),'FAIL')
 def test_no_absence(self):self.assertEqual(verdict(j(''),J+'6.10.6'),'UNKNOWN')
 def test_aux(self):self.assertEqual(verdict(j('set system ports auxiliary disable'),J+'6.11.1'),'PASS')
 def test_fortigate_timeout(self):self.assertEqual(verdict(f('set admintimeout 5'),F+'2.4.4'),'PASS');self.assertEqual(verdict(f('set admintimeout 480'),F+'2.4.4'),'FAIL')
 def test_fortigate_unset(self):self.assertEqual(verdict(f('set admintimeout 5\nunset admintimeout'),F+'2.4.4'),'UNKNOWN')
 def test_fortigate_conflict(self):self.assertEqual(verdict(f('set admintimeout 5\nset admintimeout 480'),F+'2.4.4'),'UNKNOWN')
 def test_fortigate_vdom(self):self.assertEqual(verdict('#config-version=FGT60F-7.4.3-FW-build2573:vdom=1\n'+f('set admintimeout 5'),F+'2.4.4'),'UNKNOWN')
 def test_password_partial(self):self.assertEqual(verdict('config system password-policy\nset status enable\nend\n',F+'2.2.1'),'UNKNOWN')
 def test_password_full(self):self.assertEqual(verdict('config system password-policy\nset status enable\nset apply-to admin-password\nset minimum-length 14\nend\n',F+'2.2.1'),'PASS')
 def test_password_bad(self):self.assertEqual(verdict('config system password-policy\nset status disable\nend\n',F+'2.2.1'),'FAIL')
 def test_manual(self):self.assertEqual(verdict(j(''),J+'1.1'),'MANUAL')
 def test_unsupported(self):self.assertEqual(verdict(j(''),J+'6.10.1.10'),'UNKNOWN')
 def test_snmp_secret(self):
  ir,d,r=evaluate(j('set snmp v3 usm local-engine user u privacy-aes128 privacy-password SECRETXYZ'));self.assertEqual(ir['system']['snmp']['users'][0]['privacy_algorithm'],'aes128');self.assertNotIn('SECRETXYZ',json.dumps([ir,d,r]))
 def test_logging_map(self):
  ir,d,r=evaluate(f('set hostname F')+'config log syslogd setting\nset status enable\nset server 192.0.2.50\nend\n');self.assertEqual(ir['system']['logging']['destinations'][0]['address'],'192.0.2.50')
if __name__=='__main__':unittest.main()
