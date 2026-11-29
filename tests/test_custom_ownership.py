from pathlib import Path
import unittest,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
from generate_official_domain_names import render,render_priority
class CustomOwnership(unittest.TestCase):
    def test_catalog_matches_shipped_profiles(self):
        self.assertEqual((ROOT/"src/official_domain_names.inc").read_text(),render())
        self.assertEqual((ROOT/"src/priority_domain_names.inc").read_text(),render_priority())

    def test_resident_resolves_only_custom_exact_names_at_startup(self):
        s=(ROOT/"src/runtime_main.c").read_text()
        self.assertIn("nf_custom_startup_resolve",s)
        self.assertIn("OFFICIAL_IP_PLUS_STARTUP_CUSTOM_EXACT",s)
        loop=s.split("while (g_running)",1)[1]
        self.assertNotIn("nf_custom_startup_resolve",loop)
        runtime_sources=(ROOT/"Makefile").read_text().split("RUNTIME_SOURCES :=",1)[1].split("\n\n",1)[0]
        self.assertIn("local_dns_fallback_ps5.c",runtime_sources)
        self.assertIn("custom_startup_resolver_ps5.c",runtime_sources)

    def test_custom_cache_is_source_bound_into_active_table(self):
        io=(ROOT/"src/ps5_runtime_io.c").read_text()
        read=io.split("static int read_custom_source(",1)[1].split("static int save_final_active(",1)[0]
        self.assertIn("read_policy_bytes_status",read)
        self.assertIn("custom_path(",read)
        self.assertIn("*present=1",read)
        self.assertIn("/deny-custom-ip.db",io)
        self.assertIn("/allow-custom-ip.db",io)

    def test_priority_official_refresh_is_startup_only_and_deny_only(self):
        s=(ROOT/"src/runtime_main.c").read_text()
        before=s.split("while (g_running)",1)[0]
        loop=s.split("while (g_running)",1)[1]
        self.assertIn("refresh_priority_denies",before)
        self.assertIn("NF_MODE_ALLOW_INTERNET_EXCEPT",before)
        self.assertIn("prepared_action==NF_ACTION_DENY",before)
        self.assertNotIn("refresh_priority_denies",loop)
        self.assertNotIn("nf_ipfw_backend_ps5_add_live_denies",s)
