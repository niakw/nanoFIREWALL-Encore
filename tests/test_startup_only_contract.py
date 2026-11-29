from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]
class StartupOnly(unittest.TestCase):
    def test_resident_no_live_mutation(self):
        s=(ROOT/"src/runtime_main.c").read_text()
        packet=s.split("static int run_packet_runtime(",1)[1].split("static int run_observe_runtime(",1)[0]
        loop=packet.split("while (g_running)",1)[1].split("atomic_store_explicit(&worker_stop,1",1)[0]
        for forbidden in ("nf_packet_runtime_tick(", "nf_ipfw_tx_apply(", "apply_delta", "nf_db_stage_active", "nf_packet_runtime_start(", "nf_ipfw_backend_ps5_activate(", "nf_ps5_load_policy("):
            self.assertNotIn(forbidden,loop)
        self.assertIn("nf_db_validate_next",loop)
        self.assertIn("nf_ps5_save_base",loop)
        self.assertIn("nf_ps5_save_custom",packet.split("while (g_running)",1)[0])
        self.assertNotIn("discovery_start(",packet)
        self.assertIn("custom_startup_resolver_ps5.c", (ROOT/"Makefile").read_text().split("RUNTIME_SOURCES :=",1)[1].split("\n\n",1)[0])
        self.assertIn("verified-saved-next-start",loop)
        self.assertIn("sample_reject_counters(&backend,&runtime,&tracker,&packet_evidence)",packet)
        self.assertIn("HARDWARE_TRAVERSAL_VERIFIED",s)
        self.assertIn("HARDWARE_BLOCK_PATH_VERIFIED",s)
        self.assertIn("HARDWARE_SAMPLE_ALLOW_AND_BLOCK_VERIFIED",s)
        self.assertIn("HARDWARE_EVIDENCE_SUMMARY",s)
        self.assertIn("global-hook-coverage=NOT_PROVEN",s)
        self.assertIn("counter_interval_ms=qualified?60000u:5000u",packet)
        self.assertIn("next_sample=monotonic_ms()+counter_interval_ms",packet)
        self.assertIn("reject-counter-interval-ms=",packet)
        before_loop=packet.split("while (g_running)",1)[0]
        self.assertIn("nf_ipfw_backend_ps5_activate(&backend)",before_loop)
        self.assertLess(before_loop.index("nf_ipfw_backend_ps5_activate(&backend)"),
                        before_loop.index("nf_packet_runtime_init("))
        self.assertLess(before_loop.index("nf_ipfw_backend_ps5_activate(&backend)"),
                        before_loop.index("nf_custom_startup_resolve("))
        self.assertLess(before_loop.index("nf_ipfw_backend_ps5_activate(&backend)"),
                        before_loop.index("nf_packet_runtime_start("))
        self.assertIn("nf_ps5_load_or_prepare_active_table(",before_loop)
        self.assertIn("nf_packet_runtime_adopt_prepared_table(",before_loop)
        self.assertNotIn("nf_ps5_load_or_prepare_active_table(",loop)
        self.assertNotIn("nf_packet_runtime_adopt_prepared_table(",loop)
    def test_backend_confines_early_live_writes_to_staging(self):
        s=(ROOT/"src/ipfw_backend_ps5.c").read_text()
        self.assertNotIn("!backend || backend->live || backend->fd < 0",s)
        self.assertIn("if(set!=NF_IPFW_STAGING_SET)return -1;",s)
        self.assertIn("staging_guard.staging_rule_count!=0",s)
        self.assertIn("NF_IPFW_STAGING_SET",s)
        self.assertIn("first_set!=NF_IPFW_STAGING_SET",s)
        self.assertIn("second_set!=NF_IPFW_ACTIVE_SET",s)
        self.assertNotIn("nf_ipfw_backend_ps5_apply_delta",s)
        t=(ROOT/"src/packet_runtime.c").read_text().split("nf_packet_runtime_result nf_packet_runtime_tick(",1)[1].split("nf_dns_observation_result nf_packet_runtime_observe_dns(",1)[0]
        self.assertNotIn("build_effective(",t)
        self.assertNotIn("nf_ipfw_tx_apply(",t)
    def test_next_database_never_adopted(self):
        s=(ROOT/"src/database_update.c").read_text().split("nf_db_validate_next(",1)[1]
        self.assertNotIn("p->filters=",s)
        self.assertNotIn("p->base_dns_names=",s)
        self.assertIn("nf_packet_runtime_preflight",s)
