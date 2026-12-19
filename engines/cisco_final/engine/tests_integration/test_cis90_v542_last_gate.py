"""Independent mutation gate: prove verdicts change with changed evidence."""
from pathlib import Path
import unittest

from audit_engine.cis90_all import evaluate_cis90
from webapp_cis90_v2.app import pipeline


FIXTURES = Path(__file__).resolve().parents[1] / 'CIS90_CAMPAGNE_4_CONFIGS'


def analyze(filename, changes=(), *, complete=True):
    cfg = (FIXTURES / filename).read_text(encoding='utf-8')
    for old, new in changes:
        if old not in cfg:
            raise AssertionError(f'Fixture modifiée ou commande absente : {old}')
        cfg = cfg.replace(old, new)
    parsing, ir = pipeline(cfg)
    audit = evaluate_cis90(ir, partial_config=not complete)
    return parsing, ir, {x['cis_id']: x for x in audit['automated']}, audit


class Cis90V542LastGate(unittest.TestCase):
    def test_01_ospf_md5_removed_causes_fail(self):
        f = '01_R-6NLG-HARDENED.cfg'
        before = analyze(f)[2]['3.3.2.2']['status']
        after = analyze(f, [(' ip ospf message-digest-key 1 md5 OSPF_TEST_KEY', '')])[2]['3.3.2.2']['status']
        self.assertEqual((before, after), ('PASS', 'FAIL'))

    def test_02_eigrp_keychain_removed_causes_fail(self):
        f = '01_R-6NLG-HARDENED.cfg'
        before = analyze(f)[2]['3.3.1.8']['status']
        after = analyze(f, [(' ip authentication key-chain eigrp 100 EIGRP-KEYS', '')])[2]['3.3.1.8']['status']
        self.assertEqual((before, after), ('PASS', 'FAIL'))

    def test_03_eigrp_mode_removed_causes_fail(self):
        f = '02_R-6NLG-MIXED.cfg'
        before = analyze(f)[2]['3.3.1.9']['status']
        after = analyze(f, [(' ip authentication mode eigrp 100 md5', '')])[2]['3.3.1.9']['status']
        self.assertEqual((before, after), ('PASS', 'FAIL'))

    def test_04_one_secure_vty_does_not_hide_insecure_vty(self):
        f = '03_R-6NLG-RISK.cfg'
        status = analyze(f, [(' transport input telnet\n', ' transport input ssh\n')])[2]['1.2.2']['status']
        self.assertEqual(status, 'FAIL')  # other VTY range still uses "all"

    def test_05_partial_hostname_absence_is_unknown(self):
        f = '04_R-6NLG-PARTIAL.cfg'
        before = analyze(f, complete=False)[2]['2.1.1.1.1']['status']
        after = analyze(f, [('hostname R-6NLG-PARTIAL\n', '')], complete=False)[2]['2.1.1.1.1']['status']
        self.assertEqual((before, after), ('PASS', 'UNKNOWN'))

    def test_06_secret_values_never_appear_in_exports(self):
        parsing, ir, _, audit = analyze('03_R-6NLG-RISK.cfg')
        text = str((parsing, ir, audit))
        for secret in ('DEMO_WEAK_PASSWORD', 'DEMO_ENABLE_PASSWORD', 'DEMO_VTY_PASSWORD'):
            with self.subTest(secret=secret):
                self.assertNotIn(secret, text)


if __name__ == '__main__':
    unittest.main()
