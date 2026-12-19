"""V6 presentation regression, independent of changes to the CIS90 engine."""
from io import BytesIO
from pathlib import Path
import unittest

from webapp_cis90_v2.app import create_app


CONFIG = (b'version 15.2\n'
          b'hostname UI-V6-TEST\n'
          b'interface GigabitEthernet0/0\n'
          b' ip address 192.0.2.1 255.255.255.0\n'
          b' no shutdown\n'
          b'line vty 0 4\n transport input ssh\n'
          b'end\n')


class WebAppV6UI(unittest.TestCase):
    def setUp(self):
        self.client = create_app({'TESTING': True}).test_client()
        self.client.get('/')
        with self.client.session_transaction() as sess:
            self.csrf = sess['csrf']

    def test_dashboard_v6_controls_present(self):
        response = self.client.get('/')
        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        for marker in ('deviceCard', 'familyFilter', 'csvButton', 'auditDistribution',
                       'data-tab="parsing"', 'data-tab="ir"', 'familyNav',
                       'verdictLegend', 'newAnalysis'):
            self.assertIn(marker, page)
        self.assertNotIn('evidencePanel', page)
        self.assertNotIn('VÉRIFICATION COMPLÉMENTAIRE', page)
        self.assertNotIn('manualControls', page)
        self.assertNotIn('Trois recommandations manuelles', page)

    def test_ui_assets_served(self):
        javascript = None
        for filename in ('css/v6.css', 'js/app.js'):
            with self.subTest(filename=filename):
                response = self.client.get('/static/' + filename)
                try:
                    self.assertEqual(response.status_code, 200)
                    if filename.endswith('.js'):
                        javascript = response.get_data(as_text=True)
                finally:
                    response.close()
        self.assertIn('csvExport', javascript)
        self.assertNotIn('evidencePanel()', javascript)
        self.assertNotIn('manualControls()', javascript)
        self.assertIn('download-group', javascript)
        self.assertIn('newAnalysis', javascript)

    def test_evidence_reaudit_keeps_87_rules(self):
        response = self.client.post('/api/stage/audit',
                                    data={'file': (BytesIO(CONFIG), 'ui_v6.cfg'),
                                          'complete': 'false', 'snmp_usage': 'unknown',
                                          'show_ip_ssh': '', 'rsa_modulus_bits': ''},
                                    headers={'X-CSRF-Token': self.csrf},
                                    content_type='multipart/form-data')
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True)[:250])
        self.assertEqual(len(response.get_json()['audit']['automated']), 87)

    def test_audit_report_and_existing_download_routes(self):
        result = self.client.post('/api/stage/audit',
                                  data={'file': (BytesIO(CONFIG), 'ui_v6.cfg'),
                                        'complete': 'false'},
                                  headers={'X-CSRF-Token': self.csrf},
                                  content_type='multipart/form-data')
        self.assertEqual(result.status_code, 200, result.get_data(as_text=True)[:250])
        payload = result.get_json()
        self.assertEqual(len(payload['audit']['automated']), 87)
        self.assertEqual(len(payload['audit']['manual']), 3)
        for key in ('audit_html', 'failures_html', 'technical_html', 'audit_json', 'ir_json'):
            with self.subTest(key=key):
                response = self.client.get(payload['downloads'][key])
                self.assertEqual(response.status_code, 200)
                if key == 'audit_html':
                    html = response.get_data(as_text=True)
                    self.assertIn('Vue exécutive', html)
                    self.assertIn('Non-conformités à traiter en priorité', html)
                    self.assertIn('Détail des 87 recommandations', html)
                    self.assertIn('Portée déclarée', html)
                    self.assertIn("déclarée par l'utilisateur", html)
                    self.assertNotIn('CONTRÔLES MANUELS À REVOIR', html)
                    self.assertNotIn('Trois recommandations manuelles', html)
                if key == 'audit_json':
                    exported = response.get_json()
                    self.assertNotIn('manual', exported)
                    self.assertEqual(len(exported['automated']), 87)

    def test_csrf_still_enforced(self):
        result = self.client.post('/api/stage/audit',
                                  data={'file': (BytesIO(CONFIG), 'ui_v6.cfg')},
                                  headers={'X-CSRF-Token': 'invalid'},
                                  content_type='multipart/form-data')
        self.assertEqual(result.status_code, 403)


if __name__ == '__main__':
    unittest.main()
