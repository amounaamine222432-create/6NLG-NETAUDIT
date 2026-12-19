"""Régressions des décisions documentées lors de la revue normative."""
import unittest

from parser.run_ttp import extract
from normalizer.engine import normalize_captures
from audit_engine.cis90_all import evaluate_cis90


def audit(config, partial=False, profile='all'):
    return evaluate_cis90(normalize_captures(extract(config, official=False)),
                          partial_config=partial, profile=profile)


def rule(result, cid):
    return next(x for x in result['automated'] if x['cis_id'] == cid)


class NormativeHardening(unittest.TestCase):
    def test_snmp_community_requires_business_usage(self):
        for partial, expected in ((False, 'UNKNOWN'), (True, 'UNKNOWN')):
            result = audit('snmp-server community AUDIT ro 10\n', partial=partial)
            self.assertEqual(rule(result, '1.5.1')['status'], expected)

    def test_snmp_business_context(self):
        ir = normalize_captures(extract('snmp-server community AUDIT ro 10\n', official=False))
        for in_use, status in ((True, 'NOT_APPLICABLE'), (False, 'FAIL')):
            result = evaluate_cis90(ir, partial_config=False,
                                    operational_evidence={'snmp_in_use': in_use})
            self.assertEqual(rule(result, '1.5.1')['status'], status)
            if status == 'NOT_APPLICABLE':
                self.assertIn('applicability_evidence', rule(result, '1.5.1'))

    def test_snmp_v3_without_users_or_groups(self):
        result = audit('snmp-server community AUDIT ro 10\n', partial=False)
        self.assertEqual(rule(result, '1.5.9')['status'], 'NOT_APPLICABLE')
        self.assertEqual(rule(result, '1.5.10')['status'], 'NOT_APPLICABLE')

    def test_ssh_static_and_operational_evidence(self):
        text = ('ip ssh time-out 60\n'
                'ip ssh authentication-retries 3\n')
        result = audit(text, partial=False)
        self.assertEqual(rule(result, '2.1.1.1.4')['status'], 'PASS')
        self.assertEqual(rule(result, '2.1.1.1.5')['status'], 'PASS')
        ir = normalize_captures(extract(text, official=False))
        verified = evaluate_cis90(ir, partial_config=False, operational_evidence={
            'show_ip_ssh': 'SSH Enabled - version 2.0\n'
                           'Authentication timeout: 60 secs; Authentication retries: 3'})
        self.assertEqual(rule(verified, '2.1.1.1.4')['evidence_origin'], 'OPERATIONAL')

    def test_redacted_snmp_unknown_without_verified_classification(self):
        config = 'snmp-server community MYCOMMUNITY RO 10\n'
        ir = normalize_captures(extract(config, official=False))
        document = ir.model_dump(mode='json') if hasattr(ir, 'model_dump') else ir
        document['system']['snmp']['communities'] = [{
            'identifier_redacted': True, 'access': 'ro',
            'weak_default_name': False,
        }]
        result = evaluate_cis90(document, partial_config=False)
        self.assertEqual(rule(result, '1.5.2')['status'], 'UNKNOWN')
        self.assertEqual(rule(result, '1.5.3')['status'], 'UNKNOWN')
        self.assertEqual(rule(result, '1.5.4')['status'], 'PASS')

    def test_snmp_verified_nondefault_classification(self):
        result = audit('snmp-server community MONITORING RO 10\n', partial=False)
        self.assertEqual(rule(result, '1.5.2')['status'], 'PASS')
        self.assertEqual(rule(result, '1.5.3')['status'], 'PASS')
        ir = normalize_captures(extract('snmp-server community MONITORING RO 10\n', official=False))
        doc = ir.model_dump(mode='json') if hasattr(ir, 'model_dump') else ir
        community = doc['system']['snmp']['communities'][0]
        self.assertTrue(community['default_name_classification_verified'])
        self.assertTrue(community['identifier_redacted'])
        self.assertNotIn('MONITORING', str(community))

    def test_snmp_public_private_detected_without_disclosure(self):
        for name, expected_fail in (('public', '1.5.3'), ('PRIVATE', '1.5.2')):
            with self.subTest(name=name):
                result = audit(f'snmp-server community {name} RO 10\n', partial=False)
                self.assertEqual(rule(result, expected_fail)['status'], 'FAIL')

    def test_classic_eigrp_named_rules_not_applicable_when_complete(self):
        config = 'router eigrp 100\n network 192.0.2.0 0.0.0.255\n'
        complete = audit(config, partial=False)
        partial = audit(config, partial=True)
        for cid in ('3.3.1.4', '3.3.1.5', '3.3.1.6', '3.3.1.7'):
            self.assertEqual(rule(complete, cid)['status'], 'NOT_APPLICABLE')
            self.assertEqual(rule(partial, cid)['status'], 'UNKNOWN')

    def test_explicit_scope_metadata(self):
        complete = audit('no snmp-server\n', partial=False)
        partial = audit('no snmp-server\n', partial=True)
        self.assertEqual(complete['configuration_scope'], 'COMPLETE')
        self.assertEqual(partial['configuration_scope'], 'PARTIAL')
        self.assertEqual(complete['scope_basis'], 'explicit_caller_declaration')
        self.assertEqual(partial['scope_basis'], 'explicit_caller_declaration')
        self.assertEqual(rule(complete, '1.5.7')['status'], 'NOT_APPLICABLE')
        self.assertEqual(rule(partial, '1.5.7')['status'], 'UNKNOWN')
        self.assertEqual(rule(complete, '1.5.7')['completeness_verified'], False)
        self.assertIn('applicability_condition', rule(complete, '1.5.7'))

    def test_missing_rsa_key_is_not_automatic_fail(self):
        ir = normalize_captures(extract('hostname R1\n', official=False))
        self.assertEqual(rule(evaluate_cis90(ir, partial_config=False),
                              '2.1.1.1.3')['status'], 'UNKNOWN')
        verified = evaluate_cis90(ir, partial_config=False,
                                  operational_evidence={'rsa_modulus_bits': 2048})
        self.assertEqual(rule(verified, '2.1.1.1.3')['status'], 'PASS')

    def test_complete_configuration_without_tunnel(self):
        complete = audit('hostname R1\n', partial=False)
        partial = audit('hostname R1\n', partial=True)
        self.assertEqual(rule(complete, '3.1.3')['status'], 'PASS')
        self.assertEqual(rule(partial, '3.1.3')['status'], 'UNKNOWN')

    def test_snmp_disabled_complete(self):
        self.assertEqual(rule(audit('hostname R1\nno snmp-server\n'), '1.5.7')['status'],
                         'NOT_APPLICABLE')

    def test_snmp_disabled_partial(self):
        self.assertEqual(rule(audit('no snmp-server\n', partial=True), '1.5.7')['status'],
                         'UNKNOWN')

    def test_explicit_vty_timeout(self):
        good = audit('line vty 0 4\n exec-timeout 5 0\n')
        bad = audit('line vty 0 4\n exec-timeout 0 0\n')
        self.assertEqual(rule(good, '1.2.10')['status'], 'PASS')
        self.assertEqual(rule(bad, '1.2.10')['status'], 'FAIL')

    def test_no_implicit_vty_pass(self):
        result = audit('hostname R1\n')
        self.assertEqual(rule(result, '1.2.10')['status'], 'UNKNOWN')

    def test_accounting_wrong_mode_is_fail(self):
        for mode in ('none', 'invalid'):
            with self.subTest(mode=mode):
                result = audit('aaa new-model\naaa accounting exec default ' +
                               mode + ' group radius\n')
                self.assertEqual(rule(result, '1.1.9')['status'], 'FAIL')

    def test_profile_annotation_does_not_hide_fail(self):
        result = audit('aaa new-model\n', profile='level1')
        finding = rule(result, '1.1.7')
        self.assertEqual(finding['status'], 'FAIL')
        self.assertEqual(finding['profile_scope'], 'OUT_OF_SCOPE')
        self.assertFalse(result['profile_classification_complete'])

    def test_invalid_profile(self):
        with self.assertRaises(ValueError):
            audit('hostname R1\n', profile='invalid')


if __name__ == '__main__':
    unittest.main()
