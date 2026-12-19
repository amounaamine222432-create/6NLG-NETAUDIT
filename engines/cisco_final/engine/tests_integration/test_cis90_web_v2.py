"""Tests HTTP de l'interface CIS90, sans invoquer TTP pendant les tests unitaires."""
import io
from unittest import TestCase
from unittest.mock import patch

from schemas.router_contract_v1 import RouterContractV1
from webapp_cis90_v2 import create_app


def minimal_ir():
    values = {key: ('1.0.0' if key == 'contract_version' else
                    None if key in ('interfaces', 'interface_aggregations', 'network_instances') else {})
              for key in RouterContractV1.model_fields}
    return RouterContractV1.model_validate(values).model_dump(mode='json')


class CIS90WebV2Tests(TestCase):
    def setUp(self):
        self.app = create_app({'TESTING': True, 'SECRET_KEY': 'testing-only'})
        self.client = self.app.test_client()
        self.client.get('/')
        with self.client.session_transaction() as state:
            self.csrf = state['csrf']

    def post(self, stage, text=b'hostname ROUTER1\nend\n', csrf=True):
        return self.client.post('/api/stage/' + stage,
            data={'file': (io.BytesIO(text), 'router.cfg')},
            content_type='multipart/form-data',
            headers={'X-CSRF-Token': self.csrf if csrf else 'invalid'})

    def test_health(self):
        result = self.client.get('/api/health')
        self.assertEqual(result.json['automated'], 87)

    def test_csrf_required(self):
        self.assertEqual(self.post('audit', csrf=False).status_code, 403)

    def test_pipeline_three_real_stages_and_downloads(self):
        parse = {'schema': '6nlg.safe_ttp.v1', 'record_count': 1,
                 'records': [{'line': 1, 'family': 'services', 'rule': 'hostname', 'values': {'name': 'R1'}}],
                 'ambiguous_lines': []}
        with patch('webapp_cis90_v2.app.pipeline', return_value=(parse, minimal_ir())):
            for stage in ('parsing', 'normalization', 'audit'):
                response = self.post(stage)
                self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
                self.assertTrue(response.json['ok'])
                if stage == 'audit':
                    self.assertEqual(len(response.json['audit']['automated']), 87)
                    self.assertEqual(len(response.json['audit']['manual']), 3)
                    download = response.json['downloads']
                    for name in ('technical_html', 'audit_html', 'failures_html'):
                        self.assertEqual(self.client.get(download[name]).status_code, 200)
                    self.assertNotIn('parsing_html', download)
                    self.assertNotIn('ir_html', download)
                    unified_html = self.client.get(download['technical_html']).get_data(as_text=True)
                    for expected in ('Familles de commandes extraites', 'Règles TTP principales',
                                     'Interfaces réseau et adresses IPv4', 'Services de gestion et sécurité',
                                     'Commandes Cisco IOS par famille'):
                        self.assertIn(expected, unified_html)

    def test_upload_size_and_extension(self):
        response = self.client.post('/api/stage/parsing',
            data={'file': (io.BytesIO(b'test'), 'payload.exe')},
            content_type='multipart/form-data', headers={'X-CSRF-Token': self.csrf})
        self.assertEqual(response.status_code, 422)

    def test_token_bound_to_session(self):
        self.assertEqual(self.client.get('/reports/not-a-token/audit_json').status_code, 404)


if __name__ == '__main__':
    import unittest
    unittest.main()
