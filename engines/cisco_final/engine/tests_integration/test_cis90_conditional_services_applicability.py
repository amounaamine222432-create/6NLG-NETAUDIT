"""SNMP, lines and AAA source-interface must not invent service applicability."""
import unittest

from parser.run_ttp import extract
from normalizer.engine import normalize_captures
from audit_engine.cis90_all import evaluate_cis90


def statuses(config, partial=False):
    ir = normalize_captures(extract(config, official=False))
    return {x['cis_id']: x['status'] for x in
            evaluate_cis90(ir, partial_config=partial)['automated']}


class ConditionalServicesApplicability(unittest.TestCase):
    def test_explicitly_disabled_snmp_complete_not_applicable(self):
        actual = statuses('hostname R1\nno snmp-server\n')
        for rule in ('1.5.5', '1.5.6', '1.5.8', '1.5.9', '1.5.10'):
            self.assertEqual(actual[rule], 'NOT_APPLICABLE', rule)

    def test_snmp_disable_in_partial_is_unknown(self):
        actual = statuses('no snmp-server\n', partial=True)
        for rule in ('1.5.5', '1.5.6', '1.5.8', '1.5.9', '1.5.10'):
            self.assertEqual(actual[rule], 'UNKNOWN', rule)

    def test_configured_snmp_community_without_acl_is_not_exempt(self):
        actual = statuses('snmp-server community SAFE RO\n')
        self.assertEqual(actual['1.5.5'], 'FAIL')
        self.assertEqual(actual['1.5.6'], 'FAIL')

    def test_missing_aux_and_tty_need_operational_proof(self):
        actual = statuses('aaa new-model\naaa authentication login default local\n')
        for rule in ('1.1.5', '1.2.3', '1.2.6', '1.2.8', '1.2.11'):
            self.assertEqual(actual[rule], 'UNKNOWN', rule)

    def test_configured_aux_is_checked_normally(self):
        actual = statuses('line aux 0\n transport input telnet\n exec-timeout 0 0\n')
        self.assertEqual(actual['1.2.11'], 'FAIL')
        self.assertEqual(actual['1.2.6'], 'FAIL')

    def test_local_aaa_has_no_remote_source_requirement(self):
        self.assertEqual(statuses('aaa new-model\naaa authentication login default local\n')['2.4.2'],
                         'NOT_APPLICABLE')
        self.assertEqual(statuses('aaa new-model\n', partial=True)['2.4.2'], 'UNKNOWN')

    def test_remote_aaa_without_source_is_fail(self):
        source = ('radius server RAD1\n address ipv4 192.0.2.5 auth-port 1812 acct-port 1813\n'
                  ' key 7 PLACEHOLDER\n')
        self.assertEqual(statuses(source)['2.4.2'], 'FAIL')

    def test_tftp_usage_not_declared_is_unknown(self):
        self.assertEqual(statuses('hostname R1\n')['2.4.4'], 'UNKNOWN')

    def test_tftp_used_without_source_interface_is_fail(self):
        ir = normalize_captures(extract('hostname R1\n', official=False))
        audit = evaluate_cis90(ir, partial_config=False,
                               operational_evidence={'tftp_in_use': True})
        actual = {item['cis_id']: item['status'] for item in audit['automated']}
        self.assertEqual(actual['2.4.4'], 'FAIL')


if __name__ == '__main__':
    unittest.main()
