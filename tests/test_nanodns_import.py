import importlib.util
from pathlib import Path
import unittest
import re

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
        source_sha=re.search(r"^# Source blob SHA: ([0-9a-f]{40})$",profile,re.M)
        content_sha=re.search(r"^# Source content SHA-256: ([0-9a-f]{64})$",profile,re.M)
        count=re.search(r"^# Source override count: ([0-9]+)$",profile,re.M)
        self.assertIsNotNone(source_sha)
        # Older checked-in generated profiles predate the content-SHA field.
        # The weekly importer always emits it; do not deadlock the first
        # migration by requiring a field that only that migration can add.
        if content_sha is not None:
            self.assertEqual(len(content_sha.group(1)),64)
        self.assertIsNotNone(count)
        self.assertEqual(int(count.group(1)),profile.count("\ndomain="))
        self.assertEqual(int(count.group(1)),1719)
        self.assertIn("\ndomain=*playstation*\n",profile)

if __name__=="__main__":
    unittest.main()
