"""Scénarios IOS pilotes: preuves parser+IR, sans verdict du moteur CIS."""
import unittest

from parser.run_ttp import extract
from normalizer.engine import normalize_captures


def ir_for(config):
    return normalize_captures(extract(config, official=False)).model_dump(mode='json')


class Stage5PilotTests(unittest.TestCase):
    def test_aaa_new_model_positive(self):
        self.assertIs(ir_for('aaa new-model\n')['system']['aaa']['enabled'], True)

    def test_aaa_new_model_contrary(self):
        self.assertIs(ir_for('no aaa new-model\n')['system']['aaa']['enabled'], False)

    def test_aaa_new_model_absent(self):
        self.assertIsNone(ir_for('hostname R1\n')['system']['aaa']['enabled'])

    def test_snmp_default_private(self):
        comm = ir_for('snmp-server community private RO\n')['system']['snmp']['communities']
        self.assertEqual(comm[0]['weak_default_kind'], 'private')

    def test_snmp_default_public_is_not_private(self):
        comm = ir_for('snmp-server community public RO\n')['system']['snmp']['communities']
        self.assertEqual(comm[0]['weak_default_kind'], 'public')

    def test_snmp_community_absent(self):
        self.assertFalse(ir_for('hostname R2\n')['system']['snmp']['communities'])

    def test_source_route_disabled(self):
        self.assertIs(ir_for('no ip source-route\n')['system']['ip_services']['source_routing'], False)

    def test_source_route_enabled(self):
        self.assertIs(ir_for('ip source-route\n')['system']['ip_services']['source_routing'], True)

    def test_source_route_absent_is_unknown(self):
        self.assertIsNone(ir_for('hostname R3\n')['system']['ip_services']['source_routing'])


if __name__ == '__main__':
    unittest.main()
