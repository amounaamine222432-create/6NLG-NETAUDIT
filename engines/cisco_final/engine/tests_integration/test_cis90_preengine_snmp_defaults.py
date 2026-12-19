"""Pre-engine validation: distinct default SNMP names without plaintext secrets."""
import unittest

from schemas.router_contract_v1 import SNMPCommunity


class SNMPDefaultClassificationTests(unittest.TestCase):
    def test_default_public_and_private_are_distinguishable(self):
        public = SNMPCommunity(access='ro', weak_default_name=True, weak_default_kind='public')
        private = SNMPCommunity(access='ro', weak_default_name=True, weak_default_kind='private')
        self.assertNotEqual(public.weak_default_kind, private.weak_default_kind)

    def test_non_default_does_not_invent_a_name(self):
        other = SNMPCommunity(access='ro', weak_default_name=False)
        self.assertIsNone(other.weak_default_kind)
        serialized = other.model_dump(mode='json')
        self.assertTrue(serialized['identifier_redacted'])
        self.assertNotIn('community_token', serialized)

    def test_rejects_unrecognized_weak_name(self):
        with self.assertRaises(Exception):
            SNMPCommunity(access='ro', weak_default_kind='supersecret')


if __name__ == '__main__':
    unittest.main()
