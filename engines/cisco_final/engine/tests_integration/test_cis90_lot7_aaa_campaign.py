"""Lot 7, campagne AAA : observation TTP et contrat IR sur cas distincts.

Ne retourne aucun verdict CIS. Une observation ne prouve pas toute la règle CIS.
"""
import unittest

from parser.run_ttp import extract
from normalizer.engine import normalize_captures


def result(configuration):
    captures = extract(configuration, official=False)
    ir = normalize_captures(captures).model_dump(mode='json')
    return captures, ir


class CIS90AAACampaign(unittest.TestCase):
    def test_aaa_global_present_disabled_absent(self):
        for source, expected in [('aaa new-model\n', True),
                                 ('no aaa new-model\n', False),
                                 ('hostname EDGE\n', None)]:
            with self.subTest(source=source.strip()):
                _, ir = result(source)
                self.assertIs(ir['system']['aaa']['enabled'], expected)

    def test_login_authentication_method_list(self):
        _, ir = result('aaa authentication login default local\n')
        entries = ir['system']['aaa']['authentication_method_lists']
        self.assertEqual(entries[0]['service'], 'login')
        self.assertEqual(entries[0]['methods'][0]['method'], 'local')
        _, contrary = result('aaa authentication login default none\n')
        self.assertEqual(contrary['system']['aaa']['authentication_method_lists'][0]['methods'][0]['method'], 'none')
        _, missing = result('hostname EDGE\n')
        self.assertFalse(missing['system']['aaa'].get('authentication_method_lists'))

    def test_enable_authentication_method_list(self):
        _, ir = result('aaa authentication enable default enable\n')
        entries = ir['system']['aaa']['authentication_method_lists']
        self.assertEqual(entries[0]['service'], 'enable')
        self.assertEqual(entries[0]['methods'][0]['method'], 'enable')
        _, contrary = result('aaa authentication enable default none\n')
        self.assertEqual(contrary['system']['aaa']['authentication_method_lists'][0]['methods'][0]['method'], 'none')
        _, missing = result('hostname EDGE\n')
        self.assertFalse(missing['system']['aaa'].get('authentication_method_lists'))

    def test_accounting_services_positive_and_none(self):
        for service in ('commands 15', 'connection', 'exec', 'network', 'system'):
            mode = 'start-stop'
            for source, expected_mode in (
                (f'aaa accounting {service} default {mode} group radius\n', mode),
                (f'aaa accounting {service} default none\n', 'none'),
            ):
                with self.subTest(service=service, mode=expected_mode):
                    captures, ir = result(source)
                    self.assertTrue(captures['records'])
                    entries = ir['system']['aaa']['accounting_method_lists']
                    row = next(x for x in entries if x['service'] == service.split()[0])
                    self.assertEqual(row['accounting_mode'], expected_mode)
            _, absent = result('hostname EDGE\n')
            self.assertFalse(absent['system']['aaa'].get('accounting_method_lists'))


if __name__ == '__main__':
    unittest.main()
