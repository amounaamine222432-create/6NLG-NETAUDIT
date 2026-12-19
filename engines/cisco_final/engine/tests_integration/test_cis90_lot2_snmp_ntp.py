"""Tests de parsing/IR SNMP et NTP du lot 2 (pas de verdict CIS)."""
import unittest

from parser.admin_secrets import redact_admin_secrets
from parser.run_ttp import extract
from normalizer.engine import normalize_captures


def parsed(source):
    capture = extract(source, official=False)
    return capture, normalize_captures(capture).model_dump(mode='json')


class CIS90Lot2Tests(unittest.TestCase):
    def test_ntp_authenticated_server_and_key_references(self):
        source = ('ntp authenticate\n'
                  'ntp authentication-key 10 md5 TOP_SECRET_VALUE\n'
                  'ntp trusted-key 10\n'
                  'ntp server 192.0.2.10 key 10 prefer\n')
        captures, ir = parsed(source)
        self.assertNotIn('TOP_SECRET_VALUE', str(captures))
        self.assertEqual(ir['system']['ntp']['authentication_enabled'], True)
        self.assertEqual(ir['system']['ntp']['authentication_keys'][0]['key_id'], 10)
        self.assertEqual(ir['system']['ntp']['trusted_key_ids'], [10])
        self.assertEqual(ir['system']['ntp']['servers'][0]['authentication_key_id'], 10)
        self.assertNotIn('TOP_SECRET_VALUE', str(ir))

    def test_ntp_auth_toggle(self):
        _, ir = parsed('ntp authenticate\nno ntp authenticate\n')
        self.assertIs(ir['system']['ntp']['authentication_enabled'], False)

    def test_snmp_weak_community_without_secret_leak(self):
        source = ('snmp-server community public RO MGMT\n'
                  'snmp-server community longPrivateSecret RW\n')
        captures, ir = parsed(source)
        communities = ir['system']['snmp']['communities']
        self.assertEqual([c['weak_default_name'] for c in communities], [True, False])
        self.assertEqual([c['weak_default_kind'] for c in communities], ['public', None])
        self.assertNotIn('longPrivateSecret', str(captures))
        self.assertNotIn('longPrivateSecret', str(ir))
        self.assertTrue(all(c['identifier_redacted'] for c in communities))

    def test_snmp_public_private_separately_without_plaintext(self):
        source = 'snmp-server community public RO\nsnmp-server community private RO\n'
        _, ir = parsed(source)
        communities = ir['system']['snmp']['communities']
        self.assertEqual([c['weak_default_kind'] for c in communities], ['public', 'private'])
        self.assertTrue(all(c['identifier_redacted'] is True for c in communities))
        self.assertNotIn('community_token', str(ir))

    def test_snmp_traps_group_and_host(self):
        source = ('snmp-server enable traps snmp\n'
                  'snmp-server group OPS v3 priv\n'
                  'snmp-server host 192.0.2.20 version 2c MY_COMMUNITY\n')
        captures, ir = parsed(source)
        snmp = ir['system']['snmp']
        self.assertIs(snmp['snmp_traps_enabled'], True)
        self.assertEqual(snmp['groups'][0]['security_level'], 'priv')
        self.assertEqual(snmp['hosts'][0]['version'], '2c')
        self.assertNotIn('MY_COMMUNITY', str(captures))

    def test_redaction_is_idempotent(self):
        text = ('snmp-server community private RO\n'
                'snmp-server host 192.0.2.20 communityValue\n'
                'ntp authentication-key 7 md5 secretValue\n')
        once = redact_admin_secrets(text)
        self.assertEqual(redact_admin_secrets(once), once)
        self.assertNotIn('secretValue', once)
        self.assertNotIn('communityValue', once)


if __name__ == '__main__':
    unittest.main()
