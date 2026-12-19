"""Tests de verdicts CIS90 AAA indépendants du parsing TTP."""
from copy import deepcopy
import unittest

from audit_engine.cis90_aaa import evaluate_aaa
from schemas.router_contract_v1 import RouterContractV1


def base():
    minimal = {name: ("1.0.0" if name == 'contract_version' else
                      None if name in ('interfaces', 'interface_aggregations', 'network_instances') else {})
               for name in RouterContractV1.model_fields}
    return RouterContractV1.model_validate(minimal).model_dump(mode='json')


def secure():
    ir = base()
    aaa = ir['system']['aaa']
    aaa['enabled'] = True
    aaa['authentication_method_lists'] = [
        {'name': 'default', 'service': 'login', 'methods': [{'method': 'local'}], 'local_setting': 'configured'},
        {'name': 'default', 'service': 'enable', 'methods': [{'method': 'local'}], 'local_setting': 'configured'}]
    aaa['accounting_method_lists'] = [
        {'name': 'default', 'service': svc, 'methods': [{'method': 'group', 'group_protocol': 'radius'}],
         'accounting_mode': 'start-stop', 'privilege_level': 15 if svc == 'commands' else None,
         'local_setting': 'configured'}
        for svc in ('commands', 'connection', 'exec', 'network', 'system')]
    ir['system']['management']['lines'] = [
        {'name': 'console 0', 'authentication': {'method': 'aaa', 'method_list': 'default'}},
        {'name': 'tty 0', 'authentication': {'method': 'aaa', 'method_list': 'default'}},
        {'name': 'vty 0 4', 'authentication': {'method': 'aaa', 'method_list': 'default'}}]
    return ir


def statuses(ir, partial=False):
    return {x['cis_id']: x['status'] for x in evaluate_aaa(ir, partial_config=partial)}


class CIS90AAATests(unittest.TestCase):
    def test_11_controls_present(self):
        self.assertEqual(len(evaluate_aaa(base())), 11)

    def test_complete_secure_has_11_pass(self):
        self.assertEqual(set(statuses(secure()).values()), {'PASS'})

    def test_partial_missing_remains_unknown(self):
        self.assertEqual(set(statuses(base(), partial=True).values()), {'UNKNOWN'})

    def test_complete_missing_is_fail(self):
        self.assertEqual(set(statuses(base(), partial=False).values()), {'FAIL'})

    def test_explicit_aaa_off_is_fail(self):
        ir = secure()
        ir['system']['aaa']['enabled'] = False
        self.assertEqual(set(statuses(ir).values()), {'FAIL'})

    def test_command_privilege_is_15(self):
        ir = secure()
        ir['system']['aaa']['accounting_method_lists'][0]['privilege_level'] = 1
        self.assertEqual(statuses(ir)['1.1.7'], 'FAIL')
        self.assertEqual(statuses(ir)['1.1.8'], 'PASS')

    def test_none_accounting_does_not_pass(self):
        ir = secure()
        ir['system']['aaa']['accounting_method_lists'][1]['accounting_mode'] = 'none'
        self.assertEqual(statuses(ir)['1.1.8'], 'FAIL')

    def test_vty_missing_login_list(self):
        ir = secure()
        ir['system']['management']['lines'][2]['authentication']['method_list'] = 'GHOST'
        self.assertEqual(statuses(ir, partial=False)['1.1.6'], 'FAIL')
        self.assertEqual(statuses(ir, partial=True)['1.1.6'], 'UNKNOWN')

    def test_console_not_aaa(self):
        ir = secure()
        ir['system']['management']['lines'][0]['authentication'] = {'method': 'line_password'}
        self.assertEqual(statuses(ir)['1.1.4'], 'FAIL')

    def test_vty_later_redefinition_overrides_authentication(self):
        ir = secure()
        ir['system']['management']['lines'].append(
            {'name': 'vty 2 3', 'authentication': {'method': 'line_password'}})
        self.assertEqual(statuses(ir)['1.1.6'], 'FAIL')

    def test_aaa_authentication_enable_is_not_login(self):
        ir = secure()
        ir['system']['aaa']['authentication_method_lists'] = [
            x for x in ir['system']['aaa']['authentication_method_lists'] if x['service'] != 'login']
        result = statuses(ir)
        self.assertEqual(result['1.1.2'], 'FAIL')
        self.assertEqual(result['1.1.3'], 'PASS')

    def test_named_group_missing(self):
        ir = secure()
        ir['system']['aaa']['accounting_method_lists'][2]['methods'] = [
            {'method': 'group', 'group_reference': 'UNKNOWN_GROUP'}]
        self.assertEqual(statuses(ir, partial=False)['1.1.9'], 'FAIL')
        self.assertEqual(statuses(ir, partial=True)['1.1.9'], 'UNKNOWN')

    def test_input_not_mutated(self):
        ir = secure()
        before = deepcopy(ir)
        evaluate_aaa(ir, partial_config=False)
        self.assertEqual(ir, before)


if __name__ == '__main__':
    unittest.main()
