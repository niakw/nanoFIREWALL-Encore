from pathlib import Path
import re
import unittest

ROOT=Path(__file__).resolve().parents[1]

class IpfwEncoderSafetyTests(unittest.TestCase):
    def test_encoder_has_no_kernel_mutation_path(self):
        source=(ROOT/"src"/"ipfw_encode_ps5.c").read_text(encoding="utf-8")
        header=(ROOT/"src"/"ipfw_encode_ps5.h").read_text(encoding="utf-8")
        joined=source+"\n"+header
        for pattern in (
            r"\bsetsockopt\s*\(",
            r"\bgetsockopt\s*\(",
            r"\bsocket\s*\(",
            r"\bIP_FW_ADD\b",
            r"\bIP_FW_DEL\b",
            r"\bIP_FW_FLUSH\b",
            r"\bIP_FW3\b",
        ):
            self.assertIsNone(re.search(pattern,joined),pattern)

    def test_encoder_uses_freebsd_114_instruction_abi(self):
        source=(ROOT/"src"/"ipfw_encode_ps5.c").read_text(encoding="utf-8")
        for token in (
            "struct ip_fw_rule","O_IN","F_NOT","O_IP4","O_IP6",
            "O_PROTO","O_IP_SRC_MASK","O_IP_DST_MASK",
            "O_IP6_SRC_MASK","O_IP6_DST_MASK",
            "O_IP_SRCPORT","O_IP_DSTPORT","O_ACCEPT","O_DENY",
        ):
            self.assertIn(token,source)

if __name__=="__main__":
    unittest.main()
