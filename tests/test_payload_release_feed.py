"""Only official stable ELF release metadata may appear in the manager feed."""
import importlib.util
import json
from pathlib import Path
import re
import unittest

ROOT=Path(__file__).resolve().parents[1]
SCRIPT=ROOT/"tools"/"sync_payload_catalog.py"
SPEC=importlib.util.spec_from_file_location("encore_sync",SCRIPT)
sync=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sync)

class StableCatalogTests(unittest.TestCase):
    def test_release_identity_and_hashes(self):
        manifest=json.loads((ROOT/"payloads"/"payloads.json").read_text())
        self.assertEqual(len(sync.entries(manifest)),2)
        for item in manifest["payloads"]:
            self.assertNotIn("-dev",item["version"].lower())
            self.assertEqual(item["url"],item["release_elf_url"])
            self.assertTrue(item["url"].startswith("https://github.com/niakw/"))
            self.assertEqual(item["version"],item["release_version"][1:])
            self.assertRegex(item["checksum"],r"^[a-f0-9]{64}$")
            self.assertRegex(item["last_update"],r"^20[0-9]{2}-[0-9]{2}-[0-9]{2}$")

    def test_reconciler_contract(self):
        sync.self_test()

if __name__=="__main__":
    unittest.main()
