"""Routing authentication is conditional on protocols in use."""

import unittest

from parser.run_ttp import extract
from normalizer.engine import normalize_captures
from audit_engine.cis90_all import evaluate_cis90


ROUTING_IDS = ([f'3.3.1.{n}' for n in range(1, 10)] +
               [f'3.3.2.{n}' for n in range(1, 3)] +
               [f'3.3.3.{n}' for n in range(1, 6)] + ['3.3.4.1'])


def statuses(config, partial=False):
    ir = normalize_captures(extract(config, official=False))
    audit = evaluate_cis90(ir, partial_config=partial)
    return {row['cis_id']: row['status'] for row in audit['automated']}


class RoutingApplicabilityRegression(unittest.TestCase):
    def test_all_17_are_not_applicable_without_routing_in_complete_config(self):
        result = statuses('hostname NO_ROUTING\ninterface Loopback0\n ip address 192.0.2.1 255.255.255.255\n')
        self.assertEqual({result[cid] for cid in ROUTING_IDS}, {'NOT_APPLICABLE'})

    def test_all_17_are_unknown_without_routing_in_partial_config(self):
        result = statuses('hostname FRAGMENT\n', partial=True)
        self.assertEqual({result[cid] for cid in ROUTING_IDS}, {'UNKNOWN'})

    def test_bgp_present_without_password_still_fails(self):
        result = statuses('router bgp 65000\n neighbor 192.0.2.2 remote-as 65001\n')
        self.assertEqual(result['3.3.4.1'], 'FAIL')

    def test_rip_present_without_authentication_still_fails(self):
        result = statuses('router rip\n version 2\n network 10.0.0.0\n')
        self.assertEqual(result['3.3.3.4'], 'FAIL')
        self.assertEqual(result['3.3.3.5'], 'FAIL')

    def test_ospf_present_without_area_authentication_still_fails(self):
        result = statuses('router ospf 1\n network 10.0.0.0 0.0.0.255 area 0\n')
        self.assertEqual(result['3.3.2.1'], 'FAIL')


if __name__ == '__main__':
    unittest.main()
