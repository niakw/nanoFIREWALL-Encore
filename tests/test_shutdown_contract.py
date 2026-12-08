from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]

class ShutdownContract(unittest.TestCase):
    def test_early_signal_and_stop_admission(self):
        s=(ROOT/"src/runtime_main.c").read_text()
        main=s.split("int main(void) {",1)[1]
        self.assertLess(main.index("sigaction(SIGINT"),main.index("nf_ps5_lock_acquire"))
        self.assertIn("if(!safeguard_mode&&g_running&&result==NF_PACKET_RUNTIME_OK&&policy->domain_database_loaded",s)

    def test_wan_route_option_preserves_existing_no_internet_path(self):
        s=(ROOT/"src/runtime_main.c").read_text()
        self.assertIn("if(policy->runtime.mode==NF_MODE_NO_INTERNET){\n                    if(nf_route_containment_ps5_open(&route_guard)",s)
        self.assertIn("nf_config_wan_rewrite_enabled(&policy->runtime)&&\n                   backend.table.action==NF_ACTION_DENY&&!qualified",s)
        self.assertIn("WAN routing=PRESERVED by configuration",s)
        self.assertIn("FORCED_NO_INTERNET",s)

    def test_signal_evidence_is_deferred_to_normal_context(self):
        s=(ROOT/"src/runtime_main.c").read_text()
        handler=s.split("static void on_signal(int signal_number) {",1)[1].split("}",1)[0]
        self.assertIn("g_stop_signal = signal_number;",handler)
        self.assertIn("g_running = 0;",handler)
        self.assertNotIn("log",handler)
        self.assertIn("static volatile sig_atomic_t g_stop_signal = 0;",s)
        self.assertIn("lifecycle phase=STOP_BEGIN path=packet signal=%d",s)
        self.assertIn("lifecycle phase=STOP_BEGIN path=route signal=%d",s)
        self.assertIn("lifecycle phase=STOP_RETURN signal=%d exit=%d; power-transition=UNVERIFIED",s)

    def test_stop_precedes_optional_maintenance_and_final_diagnostics(self):
        s=(ROOT/"src/runtime_main.c").read_text()
        loop=s.split("while (g_running) {",1)[1]
        self.assertIn("if (!g_running) break;\n        /*\n         * Every active mode continues to observe",loop)
        self.assertIn("if (!g_running) break;\n        if(result!=NF_PACKET_RUNTIME_OK||monotonic_ms()>=next_status)",loop)
        final=loop.split("/* Notify the updater before final diagnostic I/O",1)[1]
        self.assertLess(final.index("atomic_store_explicit(&worker_stop,1"),final.index("nf_sce_net_dump_poll"))

    def test_stalled_update_worker_never_joins_but_restores_owned_network_state_when_safe(self):
        s=(ROOT/"src/runtime_main.c").read_text()
        stop=s.index("atomic_store_explicit(&worker_stop,1")
        deadline=s.index("if(update.running&&!wait_worker_done(&update.done))",stop)
        exit_at=s.index("_exit(NF_EXIT_WORKER_STALLED)",deadline)
        join=s.index("if(update.running)pthread_join(update.thread,NULL)",exit_at)
        block=s[deadline:exit_at]
        self.assertLess(stop,deadline)
        self.assertLess(exit_at,join)
        self.assertIn("nf_native_selective_route_ps5_restore(&native_selective)",block)
        self.assertIn("nf_route_containment_ps5_restore(&route_guard)",block)
        self.assertIn("nf_route_containment_ps5_close(&route_guard)",block)
        self.assertIn("if(route_guard.compromised)",block)
        self.assertIn("route_cleanup_ok=0",block)
        self.assertLess(block.index("nf_route_containment_ps5_restore(&route_guard)"),
                        block.index("nf_route_containment_ps5_close(&route_guard)"))
        self.assertLess(block.index("nf_route_containment_ps5_close(&route_guard)"),
                        block.index("nf_ipfw_backend_ps5_deactivate(&backend)"))
        self.assertLess(block.index("nf_native_selective_route_ps5_restore(&native_selective)"),
                        block.index("nf_ipfw_backend_ps5_deactivate(&backend)"))
        self.assertLess(block.index("nf_native_selective_route_ps5_restore(&native_selective)"),
                        block.index("nf_route_containment_ps5_restore(&route_guard)"))
        self.assertIn("nf_ipfw_backend_ps5_deactivate(&backend)",block)
        self.assertIn("nf_packet_runtime_restore(&runtime)",block)
        self.assertLess(block.index("nf_ipfw_backend_ps5_deactivate(&backend)"),
                        block.index("nf_packet_runtime_restore(&runtime)"))
        self.assertIn("if(hook_restore==0)",block)
        self.assertIn("!runtime.tx_session.recovery_compromised",block)
        self.assertNotIn("pthread_join",block)
        self.assertNotIn("pthread_cancel",s)
        self.assertIn("nf_ps5_status_remove(&app->status)",block)
        self.assertIn("NF_STOP_WORKER_WAIT_MS 500u",s)

    def test_no_internet_activation_failure_and_shutdown_are_explicit(self):
        runtime=(ROOT/"src/runtime_main.c").read_text()
        route=(ROOT/"src/route_containment_ps5.c").read_text()
        self.assertIn("no_internet=NOT_ACTIVE reason=NO_VERIFIED_ROUTE_GUARD",runtime)
        self.assertIn("no_internet=NOT_ACTIVE reason=NO_VERIFIED_ROUTE_CONTAINMENT",runtime)
        self.assertIn("WAN BLOCKING NOT GUARANTEED",runtime)
        self.assertIn("shutdown=COMPROMISED recovery=NOT_PROVEN",runtime)
        shutdown=runtime.split("shutdown: update worker drained",1)[1]
        self.assertLess(shutdown.index("if(route_guard_open&&route_guard.compromised)"),
                        shutdown.index("if(route_guard_active){"))
        self.assertLess(shutdown.index("nf_route_containment_ps5_restore(&route_guard)"),
                        shutdown.index("nf_ipfw_backend_ps5_deactivate(&backend)"))
        close=route.split("int nf_route_containment_ps5_close(",1)[1]
        self.assertLess(close.index("if(residual){"),close.index("c->net_term()"))
        self.assertLess(close.index("if(residual){"),close.index("dlclose(c->module)"))
        self.assertIn("native-term=SKIPPED recovery=REBOOT_OR_NETWORK_RESET",close)
        self.assertIn("return -1;",close.split("if(residual){",1)[1].split("int term_raw",1)[0])

    def test_clean_selective_shutdown_restores_routes_before_ipfw_and_removes_status(self):
        s=(ROOT/"src/runtime_main.c").read_text()
        shutdown=s.split("shutdown: update worker drained",1)[1].split(
            "static int run_observe_runtime",1)[0]
        native=shutdown.index("nf_native_selective_route_ps5_restore(&native_selective)")
        route=shutdown.index("nf_route_containment_ps5_restore(&route_guard)")
        hooks=shutdown.index("nf_ipfw_backend_ps5_deactivate(&backend)")
        rules=shutdown.index("nf_packet_runtime_restore(&runtime)")
        self.assertLess(native,route)
        self.assertLess(route,hooks)
        self.assertLess(hooks,rules)
        self.assertIn("selective-route restore failed; reboot/network reset may be required",shutdown)
        self.assertIn("route-containment restore failed; retaining IPFW hooks/rules",shutdown)
        main=s.split("int main(void) {",1)[1]
        run=main.index("run_packet_runtime(")
        status_remove=main.rindex("nf_ps5_status_remove(&app.status)")
        self.assertLess(run,status_remove)

    def test_startup_dns_is_bounded_and_not_a_resident_worker(self):
        mk=(ROOT/"Makefile").read_text().split("RUNTIME_SOURCES :=",1)[1].split("\n\n",1)[0]
        self.assertIn("local_dns_fallback_ps5.c",mk)
        self.assertIn("custom_startup_resolver_ps5.c",mk)
        s=(ROOT/"src/runtime_main.c").read_text()
        loop=s.split("while (g_running)",1)[1]
        self.assertNotIn("nf_custom_startup_resolve",loop)

    def test_startup_dns_uses_four_bounded_preserved_resolvers(self):
        h=(ROOT/"src"/"local_dns_ps5.h").read_text()
        self.assertIn("NF_LOCAL_DNS_FALLBACK_COUNT 4u",h)
        self.assertIn("NF_LOCAL_DNS_PER_SERVER_MS 400u",h)
        for ip in ("76.76.2.0","76.76.10.0","94.140.14.140","94.140.14.141"):
            self.assertIn(ip,h)

    def test_debug_target_probe_uses_only_bounded_dns(self):
        s=(ROOT/"src/runtime_main.c").read_text()
        probe=s.split("static int diagnostic_target_coverage(",1)[1].split("typedef struct {\n    uint64_t shadow_packets;",1)[0]
        self.assertIn("nf_ps5_local_dns_fallback_all",probe)
        self.assertNotIn("getaddrinfo",probe)
        self.assertIn("TARGET_COVERAGE_SUMMARY",probe)
        self.assertIn("network_worker_stopping",probe)

class EmbeddedSafeguardWiring(unittest.TestCase):
    def test_safeguard_stays_in_startup_and_avoids_optional_network(self):
        src=(ROOT/"src/runtime_main.c").read_text()
        self.assertIn("nf_standalone_load_safeguard_latest(",src)
        self.assertIn("config-safeguard=NO_INTERNET",src)
        self.assertIn("LATEST_DENY_BASE_UNAVAILABLE_OR_INVALID",src)
        self.assertIn("safeguard=no_internet-policy-build-failed",src)
        self.assertIn("!safeguard_mode&&g_running&&result==NF_PACKET_RUNTIME_OK",src)
        self.assertIn("!safeguard_mode&&custom_saved&&nf_ps5_load_or_prepare_active_table",src)
        self.assertIn("!safeguard_mode&&policy->domain_database_loaded",src)
        self.assertIn("run_packet_runtime(&app, &policy, &firmware, safeguard_mode)",src)
        self.assertIn("native backend admission still required",src)
        self.assertIn("WAN isolation must still pass native route/IPFW verification",src)
        self.assertIn("nf_native_selective_route_ps5_restore(&native_selective)",src) 
