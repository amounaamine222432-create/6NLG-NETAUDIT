"""CIS90 Lot 7: prove observable data, never produce CIS PASS/FAIL verdicts.

Each item exercises affirmative, contrary and absent IOS input independently.
The resulting values are parser/IR evidence, not CIS compliance decisions.
"""
import unittest

from parser.run_ttp import extract
from normalizer.engine import normalize_captures


def observed(source, path):
    data = normalize_captures(extract(source, official=False)).model_dump(mode='json')
    for key in path.split('.'):
        data = data[int(key)] if isinstance(data, list) else data[key]
    return data


# Explicit, versioned proof scenarios. Negative means a contrary observed
# configuration, not necessarily a CIS non-compliance verdict.
CASES = {
    '1.2.3': ('system.management.lines.0.exec_enabled',
              'line aux 0\n no exec\n', False, 'line aux 0\n exec\n', True,
              'line aux 0\n'),
    '2.1.2': ('system.ip_services.cdp_global_enabled',
              'no cdp run\n', False, 'cdp run\n', True, 'hostname R\n'),
    '2.1.3': ('system.ip_services.bootp_server_enabled',
              'no ip bootp server\n', False, 'ip bootp server\n', True, 'hostname R\n'),
    '2.1.4': ('system.ip_services.dhcp_service_enabled',
              'no service dhcp\n', False, 'service dhcp\n', True, 'hostname R\n'),
    '2.1.5': ('system.ip_services.identd_enabled',
              'no ip identd\n', False, 'ip identd\n', True, 'hostname R\n'),
    '2.1.6': ('system.ip_services.tcp_keepalives_in_enabled',
              'service tcp-keepalives-in\n', True, 'no service tcp-keepalives-in\n', False,
              'hostname R\n'),
    '2.1.7': ('system.ip_services.tcp_keepalives_out_enabled',
              'service tcp-keepalives-out\n', True, 'no service tcp-keepalives-out\n', False,
              'hostname R\n'),
    '2.1.8': ('system.ip_services.pad_service_enabled',
              'no service pad\n', False, 'service pad\n', True, 'hostname R\n'),
    '2.2.1': ('system.logging.enabled',
              'logging on\n', True, 'no logging on\n', False, 'hostname R\n'),
    '2.2.3': ('system.logging.console_logging',
              'logging console critical\n', True, 'no logging console\n', False,
              'hostname R\n'),
    '2.3.1.1': ('system.ntp.authentication_enabled',
                 'ntp authenticate\n', True, 'no ntp authenticate\n', False,
                 'hostname R\n'),
    '3.1.2': ('interfaces.0.proxy_arp',
              'interface GigabitEthernet0/0\n no ip proxy-arp\n', False,
              'interface GigabitEthernet0/0\n ip proxy-arp\n', True,
              'interface GigabitEthernet0/0\n description WAN\n'),
    '3.1.4': ('interfaces.0.urpf_enabled',
              'interface GigabitEthernet0/0\n ip verify unicast source reachable-via rx\n', True,
              'interface GigabitEthernet0/0\n no ip verify unicast source reachable-via rx\n', False,
              'interface GigabitEthernet0/0\n description WAN\n'),
}


class CIS90Lot7EvidenceTests(unittest.TestCase):
    def test_positive_observations(self):
        for cis, (path, source, expected, *_rest) in CASES.items():
            with self.subTest(cis=cis):
                self.assertIs(observed(source, path), expected)

    def test_contrary_observations(self):
        for cis, (path, _source, _expected, source, expected, _partial) in CASES.items():
            with self.subTest(cis=cis):
                self.assertIs(observed(source, path), expected)

    def test_missing_observations_are_unknown_not_guessed(self):
        for cis, (path, _source, _expected, _neg, _neg_expected, source) in CASES.items():
            with self.subTest(cis=cis):
                self.assertIsNone(observed(source, path))

    def test_unique_benchmark_ids_and_manual_not_automatic(self):
        self.assertEqual(len(CASES), 13)
        self.assertIn('3.1.2', CASES)


if __name__ == '__main__':
    unittest.main()
