from pathlib import Path
import re
import unittest

ROOT=Path(__file__).resolve().parents[1]

class IpfwBackendSafetyTests(unittest.TestCase):
    def setUp(self):
        self.source=(ROOT/"src"/"ipfw_backend_ps5.c").read_text(encoding="utf-8")

    def test_open_checks_qualification_before_socket(self):
        gate=self.source.index("nf_ipfw_qualification_allows_runtime")
        sock=self.source.index("socket(AF_INET")
        self.assertLess(gate,sock)
        between=self.source[gate:sock]
        self.assertIn("NF_IPFW_BACKEND_UNQUALIFIED",between)

    def test_current_profile_is_still_locked(self):
        q=(ROOT/"src"/"ipfw_qualification.c").read_text(encoding="utf-8")
        self.assertIn(".evidence_id=0",q.replace(" ",""))
        self.assertIn(".capabilities=0",q.replace(" ",""))

    def test_mutation_transport_is_confined_to_backend(self):
        for path in (
            ROOT/"src"/"ipfw_encode_ps5.c",
            ROOT/"src"/"ipfw_request_ps5.c",
            ROOT/"src"/"ipfw_dump.c",
            ROOT/"src"/"ipfw_plan.c",
        ):
            source=path.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"\bgetsockopt\s*\(",source),str(path))
            self.assertIsNone(re.search(r"\bsetsockopt\s*\(",source),str(path))
            self.assertIsNone(re.search(r"\bsocket\s*\(",source),str(path))

    def test_backend_uses_direction_correct_ipfw3_control_plane(self):
        self.assertIn("getsockopt(fd, IPPROTO_IP, IP_FW3",self.source)
        self.assertIn("setsockopt(fd, IPPROTO_IP, IP_FW3",self.source)
        self.assertIn("static int ctl3_get",self.source)
        self.assertIn("static int ctl3_set",self.source)
        self.assertIn("return ctl3_set(backend->fd, request, request_size);",
                      self.source)
        self.assertNotIn("IP_FW_FLUSH",self.source)

if __name__=="__main__":
    unittest.main()
