from pathlib import Path
import unittest,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
from generate_official_domain_names import render
class CustomOwnership(unittest.TestCase):
    def test_catalog_matches_shipped_profiles(self):
        self.assertEqual((ROOT/"src/official_domain_names.inc").read_text(),render())

    def test_resident_is_ip_only(self):
        s=(ROOT/"src/runtime_main.c").read_text()
        self.assertNotIn("nf_ps5_local_dns",s)
        self.assertNotIn("discovery_start(",s)
        self.assertNotIn("local-discovery=",s)
        self.assertNotIn("nf_ps5_save_custom",s)
        self.assertIn("domain-runtime=IP_ONLY",s)
        runtime_sources=(ROOT/"Makefile").read_text().split("RUNTIME_SOURCES :=",1)[1].split("\n\n",1)[0]
        self.assertNotIn("local_dns_ps5.c",runtime_sources)
        self.assertNotIn("local_dns_fallback_ps5.c",runtime_sources)

    def test_legacy_custom_cache_is_not_consumed(self):
        io=(ROOT/"src/ps5_runtime_io.c").read_text()
        read=io.split("static int read_custom_source(",1)[1].split("static int save_final_active(",1)[0]
        self.assertIn("*present=0",read)
        self.assertNotIn("read_policy_bytes_status",read)
        self.assertNotIn("custom_path(",read)
        self.assertIn("Legacy hostname-derived custom",read)
        self.assertIn("/deny-custom-ip.db",io)
        self.assertIn("/allow-custom-ip.db",io)
