"""Tests unitaires du catalogue de code source (sans dépendre de Flask)."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from webapp_cis90_v2.source_catalog import build_catalog, read_catalog_source


class SourceCatalogTests(unittest.TestCase):
    def test_lists_only_whitelisted_files(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'parser').mkdir()
            (root / 'parser/run_ttp.py').write_text('def extract(): pass\n')
            (root / 'parser/private_credentials.py').write_text('PASSWORD = "secret"')
            catalog = build_catalog(root)
            paths = {item['path'] for item in catalog}
            self.assertIn('parser/run_ttp.py', paths)
            self.assertNotIn('parser/private_credentials.py', paths)
            self.assertEqual(read_catalog_source(root, 'parser/run_ttp.py', catalog),
                             'def extract(): pass\n')
            with self.assertRaises(KeyError):
                read_catalog_source(root, '../secrets.txt', catalog)

    def test_refuses_symlink_escape(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'parser').mkdir()
            outside = root / 'secret.py'
            outside.write_text('secret')
            (root / 'parser/run_ttp.py').symlink_to(outside)
            self.assertEqual(build_catalog(root), [])


if __name__ == '__main__':
    unittest.main()
