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

    def test_runtime_fault_does_not_restore_disabled_firewall(self):
        runtime=(ROOT/"src"/"runtime_main.c").read_text(encoding="utf-8")
        fault=runtime.index("fault-exit: retained kernel rules/hooks")
        restore=runtime.index("nf_ipfw_backend_ps5_deactivate(&backend)",fault)
        self.assertIn("return 16;",runtime[fault:restore])
        self.assertIn("nf_ipfw_dump_owned_chain",self.source)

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

    def test_backend_matches_freebsd_ipfw3_get3_transport(self):
        # FreeBSD ipfw uses do_get3() for XADD and range/set operations
        # because those commands return result data through the same buffer.
        self.assertIn("getsockopt(fd, IPPROTO_IP, IP_FW3",self.source)
        self.assertIn("setsockopt(b->fd,IPPROTO_IP,IP_FW3",self.source)
        self.assertIn('sysctlbyname("net.inet.ip.fw.tables_sets"',self.source)
        self.assertIn("rc!=0&&e==ENOENT",self.source)
        self.assertIn("disabled-staging native readback qualification",self.source)
        self.assertIn("table-load=FAILED reason=",self.source)
        self.assertIn("nf_ipfw_table_add_reply_ok",self.source)
        self.assertIn("nf_ipfw_table_list_reply_ok",self.source)
        self.assertIn("nf_ipfw_table_find_wire",self.source)
        self.assertIn("nf_ipfw_table_find_reply_ok",self.source)
        self.assertIn("table-xfind-selftest=OK",self.source)
        self.assertIn("table-xfind-selftest=UNSUPPORTED; XLIST proves stored entries only",self.source)
        self.assertIn('unsupported=rc!=0&&(e==ENOTSUP||e==EOPNOTSUPP)',self.source)
        self.assertNotIn('unsupported=rc!=0&&e==EINVAL',self.source)
        self.assertIn("table_lookup_ok",self.source)
        self.assertNotIn("qualification-hook-probe=",self.source)
        self.assertNotIn("qualification-shadow=",self.source)
        self.assertNotIn("qualification_shadow_add",self.source)
        self.assertIn("nf_ipfw_table_lookup_direction_wire",self.source)
        self.assertIn("O_IP_SRC_LOOKUP",self.source)
        self.assertIn("O_IP_DST_LOOKUP",self.source)
        self.assertIn("b->table.fixed.count+2",self.source)
        self.assertIn("protocol=ANY ports=ANY",self.source)
        self.assertIn("static int ctl3_get",self.source)
        self.assertNotIn("IP_FW_FLUSH",self.source)

    def test_live_refresh_can_only_add_exact_host_denies(self):
        self.assertIn("nf_ipfw_backend_ps5_add_live_denies",self.source)
        self.assertIn("b->table.action!=NF_ACTION_DENY",self.source)
        self.assertIn("e->prefix_length!=host",self.source)
        self.assertIn("count>NF_IPFW_TABLE_BATCH_MAX",self.source)
        self.assertIn("nf_ipfw_table_add_reply_ok",self.source)
        self.assertIn('table_find_one(b,&fresh[0],"live-deny-add")',self.source)
        self.assertNotIn("live-allow-add",self.source)

if __name__=="__main__":
    unittest.main()
