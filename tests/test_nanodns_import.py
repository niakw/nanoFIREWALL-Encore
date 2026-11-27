import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location(
    "importer", ROOT/"tools"/"import_nanodns_profile.py")
importer=importlib.util.module_from_spec(spec); spec.loader.exec_module(importer)

class NanoDnsImportTests(unittest.TestCase):
    def test_import_preserves_order_and_wildcards(self):
        src=b"""[general]\nquiet=1\n[overrides]\n*Sony*=0.0.0.0\n*.example.com=0.0.0.0\n[exceptions]\n"""
        self.assertEqual(importer.parse_nanodns(src.decode()),
                         ["*sony*","*.example.com"])
        out=importer.render(src,"repo/nanodns.ini","abc")
        self.assertIn("mode=allow_internet_except",out)
        self.assertIn("companion_dns_profile=nanodns4096",out)
        self.assertIn("domain=*sony*",out)
        self.assertNotIn("cidr=",out)

    def test_rejects_non_block_target_duplicate_and_bare_star(self):
        with self.assertRaises(ValueError):
            importer.parse_nanodns("[overrides]\na.com=1.2.3.4\n")
        with self.assertRaises(ValueError):
            importer.parse_nanodns("[overrides]\na.com=0.0.0.0\nA.COM=0.0.0.0\n")
        with self.assertRaises(ValueError):
            importer.parse_nanodns("[overrides]\n*=0.0.0.0\n")

    def test_checked_in_generated_profile_matches_source_contract(self):
        profile=(ROOT/"profiles"/"allow-internet-except-nanodns4096.ini").read_text()
        self.assertIn("Source blob SHA: e18943982073877622ce92767e1dfc20c818814e",profile)
        self.assertEqual(profile.count("\ndomain="),1719)
        self.assertIn("\ndomain=*playstation*\n",profile)

if __name__=="__main__":
    unittest.main()
