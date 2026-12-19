"""Lot 3: extraction et IR pour logging et services globaux Cisco IOS."""
import unittest

from parser.run_ttp import extract
from normalizer.engine import normalize_captures


def normalized(source):
    captures = extract(source, official=False)
    return captures, normalize_captures(captures).model_dump(mode='json')


class CIS90Lot3Tests(unittest.TestCase):
    def test_logging_global_buffer_console(self):
        captures, ir = normalized(
            'logging on\nlogging buffered 16384 informational\nlogging console critical\n'
        )
        self.assertEqual(len(captures['records']), 3)
        logging = ir['system']['logging']
        self.assertIs(logging['enabled'], True)
        self.assertEqual(logging['buffer_size_bytes'], 16384)
        self.assertEqual(logging['buffer_severity'], 'informational')
        self.assertEqual(logging['console_severity'], 'critical')

    def test_logging_negations_and_last_setting(self):
        _, ir = normalized(
            'logging on\nno logging on\nlogging buffered 4096\nno logging buffered\n'
            'logging console critical\nno logging console\n'
        )
        logging = ir['system']['logging']
        self.assertIs(logging['enabled'], False)
        self.assertIs(logging['buffered_enabled'], False)
        self.assertIsNone(logging['buffer_size_bytes'])
        self.assertIs(logging['console_logging'], False)
        self.assertIsNone(logging['console_severity'])

    def test_global_disabled_services(self):
        text = ('no cdp run\nno ip bootp server\nno service dhcp\n'
                'no ip identd\nservice tcp-keepalives-in\n'
                'service tcp-keepalives-out\nno service pad\n')
        captures, ir = normalized(text)
        self.assertEqual(len(captures['records']), 7)
        services = ir['system']['ip_services']
        for field in ('cdp_global_enabled', 'bootp_server_enabled',
                      'dhcp_service_enabled', 'identd_enabled', 'pad_service_enabled'):
            self.assertIs(services[field], False, field)
        self.assertIs(services['tcp_keepalives_in_enabled'], True)
        self.assertIs(services['tcp_keepalives_out_enabled'], True)

    def test_global_redefinitions_override(self):
        _, ir = normalized('cdp run\nno cdp run\nservice dhcp\nno service dhcp\n'
                           'no service tcp-keepalives-in\nservice tcp-keepalives-in\n')
        services = ir['system']['ip_services']
        self.assertIs(services['cdp_global_enabled'], False)
        self.assertIs(services['dhcp_service_enabled'], False)
        self.assertIs(services['tcp_keepalives_in_enabled'], True)

    def test_no_synthetic_global_service_facts(self):
        _, ir = normalized('hostname EDGE-TEST\n')
        services = ir['system']['ip_services']
        self.assertIsNone(services['cdp_global_enabled'])
        self.assertIsNone(services['bootp_server_enabled'])
        self.assertIsNone(ir['system']['logging']['enabled'])


if __name__ == '__main__':
    unittest.main()
