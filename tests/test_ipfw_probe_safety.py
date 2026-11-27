from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]

class IpfwProbeSafetyTests(unittest.TestCase):
    def setUp(self):
        self.source = (ROOT / "src" / "ipfw_probe.c").read_text(encoding="utf-8")

    def test_probe_is_read_only(self):
        forbidden = [
            r"\bsetsockopt\s*\(",
            r"\bIP_FW_ADD\b",
            r"\bIP_FW_DEL\b",
            r"\bIP_FW_FLUSH\b",
            r"opcode\s*=\s*IP_FW_XADD",
            r"opcode\s*=\s*IP_FW_XDEL",
            r"\bsend(?:to|msg)?\s*\(",
        ]
        for pattern in forbidden:
            self.assertIsNone(re.search(pattern, self.source), pattern)

    def test_probe_only_uses_get_operation(self):
        self.assertIn("IP_FW_GET", self.source)
        self.assertIn("IP_FW_DUMP_SOPTCODES", self.source)
        self.assertIn("IP_FW3", self.source)
        self.assertIn("getsockopt", self.source)
        self.assertIn("READ ONLY / MANUAL ONLY", self.source)

if __name__ == "__main__":
    unittest.main()
