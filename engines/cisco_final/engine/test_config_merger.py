import unittest
from config_merger import merge
class GenericMerge(unittest.TestCase):
    def ok(self,a,b):
        r=merge(a,b);self.assertEqual(r['conflicts'],[]);return r['merged']
    def blocked(self,a,b):self.assertIsNone(merge(a,b)['merged'])
    def test_global(self):self.assertIn('ip ssh version 2',self.ok('hostname A\n','ip ssh version 2\n'))
    def test_duplicate(self):self.assertEqual(self.ok('hostname A\n','hostname A\n'),'hostname A\n')
    def test_conflict(self):self.blocked('ip ssh version 1\n','ip ssh version 2\n')
    def test_negative(self):self.blocked('cdp run\n','no cdp run\n')
    def test_identity(self):self.blocked('hostname A\n','hostname B\n')
    def test_interface(self):self.assertIn(' shutdown\n description test',self.ok('interface Gi0/1\n shutdown\n','interface GigabitEthernet0/1\n description test\n'))
    def test_nested(self):
        a='router eigrp LAB\n address-family ipv4 autonomous-system 20\n  af-interface default\n   authentication mode md5\n  exit-af-interface\n exit-address-family\n'
        b=a.replace('authentication mode md5','authentication key-chain KEY')
        c=self.ok(a,b);self.assertIn('authentication mode md5',c);self.assertIn('authentication key-chain KEY',c);self.assertEqual(self.ok(c,b),c)
    def test_vty_overlap(self):self.blocked('line vty 0 4\n exec-timeout 10 0\n','line vty 3 8\n transport input ssh\n')
    def test_acl_sequence(self):self.assertIn(' 20 deny any',self.ok('ip access-list standard A\n 10 permit host 10.0.0.1\n','ip access-list standard A\n 20 deny any\n'))
    def test_acl_conflict(self):self.blocked('ip access-list standard A\n 10 permit any\n','ip access-list standard A\n 10 deny any\n')
    def test_acl_unnumbered(self):self.blocked('ip access-list standard A\n 10 permit any\n','ip access-list standard A\n deny any\n')
    def test_unknown(self):self.blocked('hostname A\n','foo bar\n')
    def test_unknown_existing(self):self.blocked('hostname A\n ip blah\n','logging on\n')
    def test_banner(self):self.assertIn('banner motd ^C\nWelcome\n^C',self.ok('banner motd ^C\nWelcome\n^C\n','logging on\n'))
    def test_empty(self):self.assertEqual(self.ok('hostname A\n!\n',''),'hostname A\n!\n')
    def test_multiple(self):self.assertIn('logging on',self.ok('hostname A\n',['ip ssh version 2\n','logging on\n']))
    def test_multi_conflict(self):self.blocked('hostname A\n',['ip ssh version 2\n','ip ssh version 1\n'])
    def test_input_unchanged(self):a='hostname A\n';self.ok(a,'logging on\n');self.assertEqual(a,'hostname A\n')
    def test_invalid_ssh(self):self.blocked('hostname A\n','ip ssh version 8\n')
    def test_wrong_scope(self):self.blocked('hostname A\n','exec-timeout 5 0\n')
    def test_acl_insertion(self):self.blocked('ip access-list standard A\n 20 deny any\n','ip access-list standard A\n 10 permit any\n')
    def test_snmp_disable(self):self.blocked('snmp-server community LAB ro\n','no snmp-server\n')
    def test_same_line_range(self):self.assertIn(' transport input ssh',self.ok('line vty 0\n exec-timeout 5 0\n','line vty 0 0\n transport input ssh\n'))
    def test_acl_type(self):self.blocked('ip access-list standard A\n 10 permit any\n','ip access-list extended A\n 10 permit ip any any\n')
    def test_exec_rejected(self):
        with self.assertRaises(ValueError):merge('hostname A\n','reload\n')
if __name__=='__main__':unittest.main()
