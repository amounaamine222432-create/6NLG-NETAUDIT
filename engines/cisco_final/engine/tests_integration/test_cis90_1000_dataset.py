"""Vérifie exhaustivité, variété et unicité des 1000 configurations."""
import hashlib
import json
from collections import Counter
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / 'cis90_campagne_1000'


class Dataset1000Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads((BASE / 'manifest.json').read_text(encoding='utf-8'))

    def test_exactly_1000(self):
        self.assertEqual(self.manifest['count'], 1000)
        self.assertEqual(len(self.manifest['cases']), 1000)

    def test_all_20_families_and_five_variants(self):
        categories = Counter((x['family'], x['variant']) for x in self.manifest['cases'])
        self.assertEqual(len(categories), 100)
        self.assertEqual(set(categories.values()), {10})

    def test_all_files_present_unique_nonempty(self):
        hashes = []
        for entry in self.manifest['cases']:
            path = BASE / 'configs' / entry['file']
            self.assertTrue(path.is_file(), str(path))
            contents = path.read_bytes()
            self.assertTrue(contents.endswith(b'end\n'))
            hashes.append(hashlib.sha256(contents).hexdigest())
        self.assertEqual(len(set(hashes)), 1000)


if __name__ == '__main__':
    unittest.main()
