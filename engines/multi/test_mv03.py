import unittest,json
from pathlib import Path
import jsonschema
from mv03 import run,detect,parse_f
from reference.router_contract_v1 import RouterContractV1
ROOT=Path(__file__).parent
SCHEMA=json.loads((ROOT/'reference/router_contract_v1.schema.json').read_text())
class Test(unittest.TestCase):
 def test_samples(self):
  for p in (ROOT/'samples').rglob('*.txt'):
   with self.subTest(p=p.name):
    ir,d=run(p.read_text());jsonschema.validate(ir,SCHEMA);self.assertFalse(d['audit_ready']);self.assertFalse(d['absence_inference']);self.assertTrue(d['unmapped_statements']);self.assertEqual(len(ir),16)
 def test_juniper_ssh(self):
  for v in (1,2):
   ir,d=run(f'set system host-name J\nset system services ssh protocol-version v{v}\n');self.assertEqual(ir['system']['management']['ssh']['version'],v)
 def test_juniper_inactive(self):
  ir,d=run('set system host-name J\nset system services ssh protocol-version v2\ndeactivate system services ssh\n');self.assertIsNone(ir['system']['management']['ssh']['enabled'])
 def test_juniper_conflict(self):
  ir,d=run('set system services ssh protocol-version v1\nset system services ssh protocol-version v2\n');self.assertIsNone(ir['system']['management']['ssh']['version']);self.assertTrue(d['parse_issues'])
 def test_juniper_ip(self):
  ir,d=run('set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24\nset interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64\n');self.assertEqual(ir['interfaces'][0]['ipv4']['addresses'][0]['prefix_length'],24);self.assertEqual(ir['interfaces'][0]['ipv6']['addresses'][0]['prefix_length'],64)
 def test_juniper_route(self):
  ir,d=run('set routing-options static route 0.0.0.0/0 next-hop 192.0.2.1\n');self.assertEqual(ir['routing']['static_routes'][0]['next_hop'],'192.0.2.1')
 def test_juniper_ospf(self):
  ir,d=run('set protocols ospf area 0.0.0.0 interface ge-0/0/0.0\n');self.assertEqual(ir['routing']['ospf'][0]['areas'][0]['interfaces'],['ge-0/0/0.0'])
 def test_juniper_bgp(self):
  ir,d=run('set routing-options autonomous-system 65001\nset protocols bgp group EXT neighbor 192.0.2.2 peer-as 65002\n');self.assertEqual(ir['routing']['bgp'][0]['neighbors'][0]['remote_as'],65002)
 def test_fortinet_nested(self):
  text='config system ha\nconfig ha-mgmt-interfaces\nedit 1\nset interface mgmt\nnext\nend\nend\n';r,i,v=parse_f(text);self.assertFalse(i);self.assertEqual(len(r[0][1]),3)
 def test_fortinet_interface(self):
  ir,d=run('config system interface\nedit port1\nset ip 192.0.2.1 255.255.255.0\nset allowaccess ssh ping\nset status down\nnext\nend\n');self.assertTrue(ir['system']['management']['ssh']['enabled']);self.assertIsNone(ir['system']['management']['ssh']['version']);self.assertFalse(ir['interfaces'][0]['admin_enabled'])
 def test_fortinet_dhcp(self):
  ir,d=run('config system interface\nedit wan\nset mode dhcp\nnext\nend\n');self.assertEqual(ir['interfaces'][0]['ipv4']['assignment_method'],'dhcp')
 def test_fortinet_vdom(self):
  ir,d=run('config vdom\nedit root\nconfig system interface\nedit port1\nset ip 192.0.2.1 255.255.255.0\nnext\nend\nnext\nend\n');self.assertIsNone(ir['interfaces']);self.assertEqual(d['unmapped_statements'][0][1],'VDOM_SCOPE_UNMAPPED')
 def test_fortinet_unset(self):
  ir,d=run('config system global\nset hostname F\nunset hostname\nend\n');self.assertIsNone(ir['system']['identity']['hostname'])
 def test_fortinet_vpn(self):
  ir,d=run('config vpn ipsec phase1-interface\nedit T\nset remote-gw 192.0.2.2\nset interface wan\nnext\nend\n');self.assertEqual(ir['vpn']['tunnels'][0]['remote_endpoint'],'192.0.2.2')
 def test_bad_structure(self):
  with self.assertRaises(ValueError):run('config system global\nset hostname F\n')
 def test_no_fake_absence(self):
  ir,d=run('set system host-name J\n');self.assertIsNone(ir['system']['snmp']['enabled']);self.assertIsNone(ir['routing']['bgp']);self.assertIsNone(ir['interfaces'])
 def test_secrets(self):
  ir,d=run('set system login user u authentication encrypted-password SECRETXYZ\nset snmp community SECRETXYZ authorization read-only\n');self.assertNotIn('SECRETXYZ',json.dumps([ir,d]))
 def test_ambiguous(self):
  with self.assertRaises(ValueError):detect('set system host-name J\nconfig system global\nend')
 def test_cisco_rejected(self):
  with self.assertRaises(ValueError):detect('hostname R1\nip ssh version 2\n')
if __name__=='__main__':unittest.main(verbosity=2)
