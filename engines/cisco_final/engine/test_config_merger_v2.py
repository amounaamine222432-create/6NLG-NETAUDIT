import unittest
from config_merger.engine import merge,parse,same

class GenericV2(unittest.TestCase):
    def test_ordered_acl_atomic(self):
        a='hostname R\n'; b='ip access-list standard A\n permit host 192.0.2.1\n deny any log\n permit host 192.0.2.1\n'
        r=merge(a,b); self.assertFalse(r['conflicts']); self.assertTrue(same(parse(a+b,'ref'),parse(r['merged'],'actual'))); self.assertEqual(merge(r['merged'],b)['merged'],r['merged'])
    def test_acl_existing_order_ambiguous(self):
        a='ip access-list standard A\n permit any\n'; b='ip access-list standard A\n deny any\n'; self.assertIsNone(merge(a,b)['merged'])
    def test_acl_existing_numbered_mixed(self):
        self.assertIsNone(merge('ip access-list standard A\n permit any\n','ip access-list standard A\n 10 deny any\n')['merged'])
    def test_acl_invalid_operand(self):
        self.assertIsNone(merge('hostname R\n','ip access-list standard A\n permit 999.1.2.3\n')['merged'])
    def test_acl_wrong_type(self):
        self.assertIsNone(merge('ip access-list extended A\n 10 permit ip any any\n','ip access-list standard A\n permit any\n')['merged'])
    def test_rsa_documentary(self):
        a='hostname R\ncrypto key generate rsa general-keys modulus 2048\n'; b='ip ssh version 2\n'; r=merge(a,b);self.assertFalse(r['conflicts']);self.assertIn('crypto key generate rsa general-keys modulus 2048',r['merged'])
    def test_rsa_add(self):
        self.assertIsNotNone(merge('hostname R\n','crypto key generate rsa general-keys modulus 1024\n')['merged'])
    def test_rsa_conflict(self):
        a='crypto key generate rsa general-keys modulus 2048\n'; self.assertIsNone(merge(a,a.replace('2048','1024'))['merged'])
    def test_rsa_unknown(self):
        self.assertIsNone(merge('hostname R\n','crypto key generate rsa strange\n')['merged'])
    def test_rsa_bad_scope(self):
        self.assertIsNone(merge('hostname R\n','interface Gi0/1\n crypto key generate rsa general-keys modulus 2048\n')['merged'])
    def test_conflict_remains(self):
        self.assertIsNone(merge('no cdp run\n','cdp run\n')['merged'])
    def test_overlap_remains(self):
        self.assertIsNone(merge('line vty 0 4\n transport input ssh\n','line vty 2 4\n transport input telnet\n')['merged'])
if __name__=='__main__':unittest.main()
