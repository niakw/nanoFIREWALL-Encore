from pathlib import Path
import re
import unittest

ROOT=Path(__file__).resolve().parents[1]

class IpfwRequestSafetyTests(unittest.TestCase):
    def test_request_builders_do_not_touch_kernel(self):
        source=(ROOT/"src"/"ipfw_request_ps5.c").read_text(encoding="utf-8")
        for pattern in (
            r"\bsetsockopt\s*\(",
            r"\bgetsockopt\s*\(",
            r"\bsocket\s*\(",
            r"\bclose\s*\(",
        ):
            self.assertIsNone(re.search(pattern,source),pattern)

    def test_exact_ipfw3_formats_are_named(self):
        source=(ROOT/"src"/"ipfw_request_ps5.c").read_text(encoding="utf-8")
        for token in (
            "IP_FW_XADD","IPFW_TLV_RULE_LIST","ipfw_obj_ctlv",
            "IP_FW_XDEL","IPFW_TLV_RANGE","IPFW_RCFLAG_RANGE",
            "ipfw_range_header",
        ):
            self.assertIn(token,source)

if __name__=="__main__":
    unittest.main()
