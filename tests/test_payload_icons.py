"""Payload Manager (itsPLK) icon catalog contract and cache revision."""
import base64
import json
from pathlib import Path
import unittest
from urllib.parse import urljoin
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "payloads" / "payloads.json"
ICONS = ROOT / "payloads" / "icons.json"


class PayloadIconContract(unittest.TestCase):
    def test_both_icons_decode_with_supported_ps5_format(self):
        catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
        icons = json.loads(ICONS.read_text(encoding="utf-8"))["icons"]
        self.assertEqual(len(catalog["payloads"]), 2)
        self.assertEqual(len(icons), 2)
        self.assertEqual(catalog["icons_url"], "icons.json?rev=20261208-1")
        for repo in ("nanoDNS-Encore", "nanoFIREWALL-Encore"):
            source = f"https://raw.githubusercontent.com/niakw/{repo}/main/payloads/payloads.json"
            resolved = urljoin(source, catalog["icons_url"])
            self.assertEqual(resolved, source.rsplit("/", 1)[0] + "/" + catalog["icons_url"])
        for entry in catalog["payloads"]:
            key = entry["icon_key"]
            self.assertIn(key, icons)
            self.assertLessEqual(len(key.encode("utf-8")), 127)
            data_uri = icons[key]
            self.assertTrue(data_uri.startswith("data:image/svg+xml;base64,"))
            self.assertLessEqual(len(data_uri), 12288)
            svg = base64.b64decode(data_uri.split(",", 1)[1], validate=True)
            self.assertTrue(svg)
            self.assertEqual(ElementTree.fromstring(svg).tag,
                             "{http://www.w3.org/2000/svg}svg")


if __name__ == "__main__":
    unittest.main()
