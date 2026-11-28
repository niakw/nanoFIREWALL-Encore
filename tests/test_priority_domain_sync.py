import json
from pathlib import Path
import re
import unittest

ROOT=Path(__file__).resolve().parents[1]

class PriorityDomainSync(unittest.TestCase):
    def test_runtime_priority_domains_match_intel_source(self):
        cfg=json.loads((ROOT/"intel"/"sources.json").read_text())
        expected=cfg["dns_observation"]["priority_exact_domains"]
        src=(ROOT/"src"/"startup_priority_domains.inc").read_text()
        actual=re.findall(r'"([^"]+)"',src)
        self.assertEqual(actual,expected)
        self.assertEqual(len(actual),len(set(actual)))
        for name in actual:
            self.assertNotIn("*",name)

if __name__=="__main__":
    unittest.main()
