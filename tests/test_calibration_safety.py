from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "src" / "calibration.c").read_text(encoding="utf-8")

class CalibrationSafetyTests(unittest.TestCase):
    def test_only_expected_sony_symbols_are_resolved(self):
        symbols = re.findall(r'dlsym\(h, "([^"]+)"\)', SOURCE)
        self.assertEqual(set(symbols), {
            "sceNetInit",
            "sceNetTerm",
            "sceNetConfigGetDefaultRoute",
            "sceNetConfigGetDefaultRoute6",
            "sceNetGetNameToIndex",
        })

    def test_no_mutator_names_or_network_io(self):
        self.assertIsNone(re.search(
            r"sceNetConfig(?:Add|Del|Set|Flush|Down|Up|Clean)", SOURCE))
        for name in ("socket(", "connect(", "send(", "sendto(", "write("):
            self.assertNotIn(name, SOURCE)

    def test_gateway_bytes_are_never_formatted(self):
        self.assertIn("bytes_logged=0", SOURCE)
        self.assertNotIn("inet_ntop", SOURCE)
        self.assertNotIn('printf("gateway', SOURCE)
        self.assertNotIn("puts(v6", SOURCE)

    def test_manual_only_banner_is_explicit(self):
        self.assertIn("READ ONLY; DO NOT AUTOLOAD", SOURCE)
        self.assertIn("route mutations attempted=0", SOURCE)

if __name__ == "__main__":
    unittest.main()
