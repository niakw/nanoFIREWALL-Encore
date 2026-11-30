from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]

class SceNetDumpContract(unittest.TestCase):
    def test_native_dump_is_bounded_readonly_and_denylist_only(self):
        c=(ROOT/"src"/"sce_net_dump_ps5.c").read_text()
        h=(ROOT/"src"/"sce_net_dump_ps5.h").read_text()
        r=(ROOT/"src"/"runtime_main.c").read_text()
        mk=(ROOT/"Makefile").read_text()

        for symbol in ("sceNetInit","sceNetTerm","sceNetDumpCreate","sceNetDumpRead","sceNetDumpDestroy"):
            self.assertIn(symbol,c)
        self.assertIn("NF_SCE_DUMP_DONTWAIT 0x20u",c)
        self.assertIn("NF_SCE_DUMP_MAX_REMOTE 128u",c)
        self.assertIn("NF_SCE_DUMP_MAX_READS_PER_POLL 4u",c)
        self.assertIn("remote_port!=80u&&remote_port!=443u",c)
        self.assertIn("payload-persistence=NONE",c)
        self.assertNotIn("sceNetConfig",c)
        self.assertNotIn("BIOCSETIF",c)
        self.assertNotIn("open(\"/dev/bpf",c)
        self.assertNotIn("send(",c)
        self.assertNotIn("write(",c)

        self.assertIn("nf_sce_net_dump_start",h)
        self.assertIn("src/sce_net_dump_ps5.c",mk)
        self.assertIn("policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT",r)
        self.assertIn("nf_sce_net_dump_poll(&backend.table)",r)
        self.assertIn("nf_sce_net_dump_stop()",r)

        start=r.index("sce_dump_active=nf_sce_net_dump_start()==0")
        loop=r.index("while (g_running)")
        stop=r.index("nf_sce_net_dump_stop();")
        route_restore=r.index("nf_native_selective_route_ps5_restore(&native_selective)", stop)
        self.assertLess(start,loop)
        self.assertLess(loop,stop)
        self.assertLess(stop,route_restore)

    def test_observer_logs_only_metadata_needed_for_root_cause(self):
        c=(ROOT/"src"/"sce_net_dump_ps5.c").read_text()
        self.assertIn("SCE_NET_DUMP_TRAFFIC",c)
        self.assertIn("active-deny-table=%s",c)
        self.assertIn("SCE_NET_DUMP_SUMMARY",c)
        self.assertNotIn("payload=",c)
        self.assertNotIn("DNS_QUERY",c)
        self.assertNotIn("DNS_RESPONSE",c)

if __name__=="__main__":
    unittest.main()
