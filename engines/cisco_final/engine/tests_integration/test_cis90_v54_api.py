"""V5.4 Flask API regression, including CSRF and optional evidence JSON.

Run inside the full WSL repository, where webapp_cis90_v2 dependencies exist.
"""
from io import BytesIO
import json
import unittest

from webapp_cis90_v2.app import create_app


CONFIG = (b'hostname EVIDENCE-TEST\n'
          b'ip domain-name example.test\n'
          b'interface Loopback0\n ip address 192.0.2.1 255.255.255.255\n'
          b'no snmp-server\nend\n')


class EvidenceApiV54(unittest.TestCase):
    def setUp(self):
        self.client = create_app({'TESTING': True}).test_client()
        self.client.get('/')
        with self.client.session_transaction() as session:
            self.csrf = session['csrf']

    def post(self, extra=None, token=True, *, complete=True, config=CONFIG):
        data = {'complete': 'true' if complete else 'false',
                'file': (BytesIO(config), 'test.cfg')}
        if extra is not None:
            data['evidence_json'] = json.dumps(extra)
        return self.client.post('/api/stage/audit', data=data,
                                headers={'X-CSRF-Token': self.csrf if token else 'invalid'},
                                content_type='multipart/form-data')

    @staticmethod
    def finding(payload, cid):
        return next(item for item in payload['audit']['automated'] if item['cis_id'] == cid)

    def test_without_evidence_preserves_unknown(self):
        response = self.post()
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True)[:250])
        self.assertEqual(self.finding(response.get_json(), '2.4.4')['status'], 'UNKNOWN')

    def test_explicit_tftp_and_rsa_evidence(self):
        response = self.post({'tftp_in_use': False,
                              'show_crypto_key_mypubkey_rsa': 'Key size: 2048 bits'})
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True)[:250])
        body = response.get_json()
        self.assertEqual(self.finding(body, '2.4.4')['status'], 'NOT_APPLICABLE')
        rsa = self.finding(body, '2.1.1.1.3')
        self.assertEqual(rsa['status'], 'PASS')
        self.assertEqual(rsa['evidence_origin'], 'OPERATIONAL')

    def test_reject_invalid_evidence_and_missing_csrf(self):
        self.assertEqual(self.post(token=False).status_code, 403)
        self.assertEqual(self.post({'tftp_in_use': 'false'}).status_code, 422)
        self.assertEqual(self.post({'urpf_interfaces': []}).status_code, 422)

    def test_verified_absence_of_aux_tty_is_not_applicable(self):
        inventory = {'source': 'operator_verified_show_line',
                     'aux_present': False, 'tty_present': False}
        response = self.post({'line_inventory': inventory})
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True)[:250])
        for cid in ('1.1.5', '1.2.3', '1.2.6', '1.2.8', '1.2.11'):
            item = self.finding(response.get_json(), cid)
            self.assertEqual(item['status'], 'NOT_APPLICABLE', cid)
            self.assertEqual(item['evidence_origin'], 'OPERATIONAL', cid)

    def test_presence_does_not_invent_aux_tty_settings(self):
        inventory = {'source': 'operator_verified_show_line',
                     'aux_present': True, 'tty_present': True}
        response = self.post({'line_inventory': inventory})
        self.assertEqual(response.status_code, 200)
        for cid in ('1.1.5', '1.2.3', '1.2.6', '1.2.8', '1.2.11'):
            self.assertEqual(self.finding(response.get_json(), cid)['status'], 'UNKNOWN', cid)

    def test_invalid_line_inventory_rejected(self):
        for inventory in (
            {'source': 'show line', 'aux_present': False, 'tty_present': False},
            {'source': 'operator_verified_show_line', 'aux_present': 0, 'tty_present': False},
            {'source': 'operator_verified_show_line', 'aux_present': False},
        ):
            self.assertEqual(self.post({'line_inventory': inventory}).status_code, 422)

    def test_partial_vty_ssh_does_not_claim_all_lines_secure(self):
        fragment = (b'hostname TEST-PARTIAL\n'
                    b'line vty 0 4\n transport input ssh\n')
        response = self.post(complete=False, config=fragment)
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True)[:250])
        body = response.get_json()
        self.assertEqual(self.finding(body, '1.2.2')['status'], 'UNKNOWN')
        self.assertEqual(self.finding(body, '2.1.1.1.1')['status'], 'PASS')


if __name__ == '__main__':
    unittest.main()
